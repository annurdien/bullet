"""Spec linter, standalone isolation tests, and antislop gate for Bullet skills."""

from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import unquote
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = REPO_ROOT / "skills"
SKILLS = ("bullet-setup", "bullet-audit", "bullet-resolve", "bullet-report")
SEMGREP_SKILLS = ("bullet-audit", "bullet-resolve")
SEMGREP_FILES = ("android.yaml", "ios.yaml", "flutter.yaml", "react-native-capacitor.yaml")
SCAN_SUFFIXES = frozenset({".md", ".py", ".json", ".yaml", ".yml", ".svg"})

_SKILL_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_FIRST_PERSON_I_RE = re.compile(r"\bI\b")
_FIRST_SECOND_PERSON_RE = re.compile(
    r"\b(?:we|we're|we'll|you|you're|you'll|your|yours|our|ours)\b",
    re.IGNORECASE,
)
_WORKFLOW_SUMMARY_PATTERNS = (
    re.compile(r"\bruns\s+preflight\b", re.IGNORECASE),
    re.compile(r"\bfirst\s+runs\b", re.IGNORECASE),
    re.compile(r"\bthen\s+normalizes\b", re.IGNORECASE),
    re.compile(r"\bthen\s+runs\b", re.IGNORECASE),
    re.compile(r"\bstep\s+1\b", re.IGNORECASE),
    re.compile(r"\bexecutes\s+scripts?\b", re.IGNORECASE),
    re.compile(r"\binvokes\s+scripts?\b", re.IGNORECASE),
)
_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
_HTML_IMG_SRC_RE = re.compile(
    r"""<img\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')""",
    re.IGNORECASE,
)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_REF_MD_LITERAL_RE = re.compile(r"references/([A-Za-z0-9._-]+\.md)")
_BARE_SCRIPTS_RE = re.compile(r"(?<!python3 )scripts/([A-Za-z0-9_.-]+\.py)")
_ALL_SCRIPTS_RE = re.compile(r"scripts/([A-Za-z0-9_.-]+\.py)")
_DOT_SLASH_SCRIPTS_RE = re.compile(r"\./scripts/[A-Za-z0-9_.-]+\.py")
_IGNORED_LINK_PREFIXES = ("http://", "https://", "mailto:", "#")
_IGNORED_IMG_PREFIXES = ("http://", "https://", "data:")

_MAX_NAME_CHARS = 64
_MAX_DESCRIPTION_CHARS = 500
_MAX_BODY_WORDS = 500
_MAX_TOTAL_WORDS = 550


def _load_lint_antislop_text():
    script_path = SKILLS_DIR / "bullet-report" / "scripts" / "generate_report.py"
    spec = importlib.util.spec_from_file_location("bullet_skill_lint_report", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod.lint_antislop_text


def _parse_frontmatter(text: str, source: Path) -> tuple[dict[str, str], str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError(f"{source}: missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise AssertionError(f"{source}: missing closing YAML frontmatter delimiter '---'")

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])
    data: dict[str, str] = {}
    idx = 0
    while idx < len(fm_lines):
        raw = fm_lines[idx]
        if not raw.strip() or raw.lstrip().startswith("#"):
            idx += 1
            continue
        if ":" not in raw:
            raise AssertionError(f"{source}: invalid frontmatter line: {raw!r}")
        key, value = raw.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise AssertionError(f"{source}: empty frontmatter key on line: {raw!r}")
        if value in ("|", ">", "|-", ">-"):
            block: list[str] = []
            idx += 1
            while idx < len(fm_lines) and (
                fm_lines[idx].startswith((" ", "\t")) or not fm_lines[idx].strip()
            ):
                block.append(fm_lines[idx].strip())
                idx += 1
            joiner = "\n" if value.startswith("|") else " "
            data[key] = joiner.join(part for part in block if part).strip()
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        data[key] = value
        idx += 1
    return data, body


def _has_future_annotations(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            if any(alias.name == "annotations" for alias in node.names):
                return True
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            if isinstance(node.value.value, str):
                continue
        else:
            break
    return False


def _annotation_has_bitor(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.BinOp) and isinstance(child.op, ast.BitOr):
            return True
    return False


def _iter_non_fenced_lines(text: str):
    in_code_fence = False
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line.strip().startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if not in_code_fence:
            yield line_no, line


def _extract_link_target(raw_target: str) -> str:
    target = raw_target.strip()
    if target.startswith("<") and ">" in target:
        return target[1 : target.index(">")].strip()
    if " " in target:
        target = target.split(None, 1)[0]
    return target


def _python3_cmd() -> str:
    return shutil.which("python3") or sys.executable


class TestSkillLint(unittest.TestCase):
    def test_skill_frontmatter_and_word_budgets(self) -> None:
        for skill in SKILLS:
            skill_dir = SKILLS_DIR / skill
            skill_md = skill_dir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing {skill_md}")
            content = skill_md.read_text(encoding="utf-8")
            frontmatter, body = _parse_frontmatter(content, skill_md)

            name = frontmatter.get("name", "")
            self.assertTrue(name, f"{skill_md}: missing frontmatter 'name'")
            self.assertLessEqual(
                len(name),
                _MAX_NAME_CHARS,
                f"{skill_md}: name exceeds {_MAX_NAME_CHARS} chars: {name!r}",
            )
            self.assertIsNotNone(
                _SKILL_NAME_RE.fullmatch(name),
                f"{skill_md}: name must be lowercase alphanumeric/hyphens: {name!r}",
            )
            self.assertEqual(
                name,
                skill_dir.name,
                f"{skill_md}: name {name!r} does not match directory {skill_dir.name!r}",
            )

            description = frontmatter.get("description", "")
            self.assertTrue(description, f"{skill_md}: missing frontmatter 'description'")
            self.assertTrue(
                description.startswith("Use when "),
                f"{skill_md}: description must start with 'Use when ': {description!r}",
            )
            self.assertLessEqual(
                len(description),
                _MAX_DESCRIPTION_CHARS,
                f"{skill_md}: description is {len(description)} chars (max {_MAX_DESCRIPTION_CHARS})",
            )
            self.assertIsNone(
                _FIRST_PERSON_I_RE.search(description),
                f"{skill_md}: description must be third-person (found 'I'): {description!r}",
            )
            person_match = _FIRST_SECOND_PERSON_RE.search(description)
            self.assertIsNone(
                person_match,
                f"{skill_md}: description must be third-person (found {person_match.group(0) if person_match else ''!r})",
            )
            for pattern in _WORKFLOW_SUMMARY_PATTERNS:
                self.assertIsNone(
                    pattern.search(description),
                    f"{skill_md}: description leaks workflow step ({pattern.pattern}): {description!r}",
                )

            body_words = len(body.split())
            total_words = len(content.split())
            self.assertLessEqual(
                body_words,
                _MAX_BODY_WORDS,
                f"{skill_md}: body word count {body_words} exceeds {_MAX_BODY_WORDS}",
            )
            self.assertLessEqual(
                total_words,
                _MAX_TOTAL_WORDS,
                f"{skill_md}: total word count {total_words} exceeds {_MAX_TOTAL_WORDS}",
            )

    def test_links_and_no_parent_escapes(self) -> None:
        # Check zero '../../' escapes anywhere inside skills/.
        escapes: list[str] = []
        for path in sorted(SKILLS_DIR.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in SCAN_SUFFIXES:
                continue
            text = path.read_text(encoding="utf-8")
            for line_no, line in enumerate(text.splitlines(), start=1):
                if "../../" in line:
                    rel = path.relative_to(REPO_ROOT)
                    escapes.append(f"{rel}:{line_no}: {line.strip()}")
        self.assertEqual(escapes, [], "Found parent-escape '../../' paths:\n" + "\n".join(escapes))

        # Check all relative Markdown links inside SKILL.md and references/*.md.
        broken_links: list[str] = []
        for skill in SKILLS:
            skill_dir = (SKILLS_DIR / skill).resolve()
            md_files = [skill_dir / "SKILL.md"] + sorted((skill_dir / "references").glob("*.md"))
            for md_file in md_files:
                content = md_file.read_text(encoding="utf-8")
                for line_no, line in _iter_non_fenced_lines(content):
                    cleaned = _INLINE_CODE_RE.sub("", line)
                    for match in _MD_LINK_RE.finditer(cleaned):
                        target = _extract_link_target(match.group(1))
                        if not target or target.startswith(_IGNORED_LINK_PREFIXES):
                            continue
                        path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
                        if not path_part:
                            continue
                        resolved = (md_file.parent / path_part).resolve()
                        rel_md = md_file.relative_to(REPO_ROOT)
                        if not resolved.exists():
                            broken_links.append(f"{rel_md}:{line_no}: missing target '{target}'")
                        elif skill_dir not in resolved.parents and resolved != skill_dir:
                            broken_links.append(
                                f"{rel_md}:{line_no}: link escapes skill dir '{target}'"
                            )
        self.assertEqual(
            broken_links,
            [],
            "Broken or escaping Markdown links:\n" + "\n".join(broken_links),
        )

        # Check every references/<file>.md literal inside skills/<skill>/scripts/*.py exists.
        stale_refs: list[str] = []
        for skill in SKILLS:
            skill_dir = SKILLS_DIR / skill
            refs_dir = skill_dir / "references"
            for script in sorted((skill_dir / "scripts").glob("*.py")):
                source = script.read_text(encoding="utf-8")
                tree = ast.parse(source, filename=str(script))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        for ref_name in _REF_MD_LITERAL_RE.findall(node.value):
                            expected = refs_dir / ref_name
                            if not expected.is_file():
                                rel_script = script.relative_to(REPO_ROOT)
                                line_no = getattr(node, "lineno", 0)
                                stale_refs.append(
                                    f"{rel_script}:{line_no}: references/{ref_name} not found in {refs_dir.relative_to(REPO_ROOT)}"
                                )
        self.assertEqual(
            stale_refs,
            [],
            "Stale references/*.md literals in scripts:\n" + "\n".join(stale_refs),
        )

    def test_explicit_interpreter_invocations(self) -> None:
        violations: list[str] = []
        for skill in SKILLS:
            skill_dir = SKILLS_DIR / skill
            skill_md = skill_dir / "SKILL.md"
            text = skill_md.read_text(encoding="utf-8")
            rel_md = skill_md.relative_to(REPO_ROOT)
            for line_no, line in enumerate(text.splitlines(), start=1):
                for match in _DOT_SLASH_SCRIPTS_RE.finditer(line):
                    violations.append(
                        f"{rel_md}:{line_no}: bare './scripts/' invocation '{match.group(0)}'"
                    )
                for match in _BARE_SCRIPTS_RE.finditer(line):
                    violations.append(
                        f"{rel_md}:{line_no}: script path missing explicit 'python3 ' prefix '{match.group(0)}'"
                    )
                for match in _ALL_SCRIPTS_RE.finditer(line):
                    script_name = match.group(1)
                    if not (skill_dir / "scripts" / script_name).is_file():
                        violations.append(
                            f"{rel_md}:{line_no}: referenced script does not exist 'scripts/{script_name}'"
                        )
        self.assertEqual(
            violations,
            [],
            "Invalid script invocations in SKILL.md:\n" + "\n".join(violations),
        )

    def test_all_scripts_python39_compatible_and_help_works(self) -> None:
        all_scripts = sorted(SKILLS_DIR.glob("*/scripts/*.py"))
        scripts = [p for p in all_scripts if not p.name.startswith("_")]
        self.assertEqual(
            len(scripts),
            10,
            f"Expected 10 CLI skill scripts, found {len(scripts)}: {[str(p) for p in scripts]}",
        )
        match_node_type = getattr(ast, "Match", None)
        python_bin = _python3_cmd()

        for script in all_scripts:
            rel = script.relative_to(REPO_ROOT)
            source = script.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(script))

            if match_node_type is not None:
                match_nodes = [n for n in ast.walk(tree) if isinstance(n, match_node_type)]
                self.assertEqual(
                    match_nodes,
                    [],
                    f"{rel}: uses Python 3.10+ match statement",
                )

            if not _has_future_annotations(tree):
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        args = (
                            list(node.args.posonlyargs)
                            + list(node.args.args)
                            + list(node.args.kwonlyargs)
                        )
                        if node.args.vararg is not None:
                            args.append(node.args.vararg)
                        if node.args.kwarg is not None:
                            args.append(node.args.kwarg)
                        for arg in args:
                            self.assertFalse(
                                _annotation_has_bitor(arg.annotation),
                                f"{rel}:{arg.lineno}: PEP 604 '|' annotation without future annotations",
                            )
                        self.assertFalse(
                            _annotation_has_bitor(node.returns),
                            f"{rel}:{node.lineno}: PEP 604 '|' return annotation without future annotations",
                        )
                    elif isinstance(node, ast.AnnAssign):
                        self.assertFalse(
                            _annotation_has_bitor(node.annotation),
                            f"{rel}:{node.lineno}: PEP 604 '|' annotation without future annotations",
                        )

            if script.name.startswith("_"):
                continue

            proc = subprocess.run(
                [python_bin, str(script), "--help"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"{rel} --help failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
            )
            combined = f"{proc.stdout}\n{proc.stderr}".lower()
            self.assertIn(
                "usage",
                combined,
                f"{rel} --help output missing usage text:\n{combined}",
            )

    def test_standalone_skill_isolation(self) -> None:
        python_bin = _python3_cmd()
        for skill in SKILLS:
            src_dir = SKILLS_DIR / skill
            with tempfile.TemporaryDirectory(prefix=f"bullet-iso-{skill}-") as tmp:
                iso_dir = Path(tmp) / skill
                shutil.copytree(src_dir, iso_dir)

                # Verify bundled assets per skill.
                if skill in ("bullet-audit", "bullet-resolve", "bullet-report"):
                    schema_path = iso_dir / "assets" / "bullet-findings.schema.json"
                    self.assertTrue(schema_path.is_file(), f"{skill}: missing bundled schema")
                    schema_data = json.loads(schema_path.read_text(encoding="utf-8"))
                    self.assertIsInstance(schema_data, dict, f"{skill}: schema is not a JSON object")
                if skill == "bullet-setup":
                    compose_path = iso_dir / "assets" / "docker-compose.mobsf.yml"
                    self.assertTrue(compose_path.is_file(), "bullet-setup: missing docker-compose.mobsf.yml")

                # Verify skill-specific bundled assets.
                if skill in SEMGREP_SKILLS:
                    for semgrep_file in SEMGREP_FILES:
                        rule_path = iso_dir / "assets" / "semgrep" / semgrep_file
                        self.assertTrue(rule_path.is_file(), f"{skill}: missing {semgrep_file}")
                        self.assertTrue(
                            rule_path.read_text(encoding="utf-8").strip(),
                            f"{skill}: empty {semgrep_file}",
                        )
                if skill == "bullet-report":
                    logo_path = iso_dir / "assets" / "bullet-logo.svg"
                    self.assertTrue(logo_path.is_file(), "bullet-report: missing bullet-logo.svg")
                    root = ET.fromstring(logo_path.read_text(encoding="utf-8"))
                    self.assertTrue(root.tag.endswith("svg"), f"Invalid SVG root: {root.tag}")
                    mark_path = iso_dir / "assets" / "bullet-logo-without-word.png"
                    self.assertTrue(
                        mark_path.is_file(),
                        "bullet-report: missing bullet-logo-without-word.png",
                    )
                    self.assertTrue(
                        mark_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"),
                        "bullet-report: invalid bullet-logo-without-word.png header",
                    )

                # Every CLI script in the isolated skill directory must run --help standalone.
                scripts = [p for p in sorted((iso_dir / "scripts").glob("*.py")) if not p.name.startswith("_")]
                self.assertTrue(scripts, f"{skill}: no scripts found")
                for script in scripts:
                    proc = subprocess.run(
                        [python_bin, str(script), "--help"],
                        cwd=str(iso_dir),
                        capture_output=True,
                        text=True,
                        timeout=30,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"Isolated {skill}/{script.name} --help failed (rc={proc.returncode}):\n"
                        f"{proc.stdout}\n{proc.stderr}",
                    )
                    self.assertNotIn("FileNotFoundError", proc.stderr)
                    self.assertNotIn("ModuleNotFoundError", proc.stderr)

    def test_readme_links_and_assets_exist(self) -> None:
        readme_path = REPO_ROOT / "README.md"
        self.assertTrue(readme_path.is_file(), f"Missing {readme_path}")
        repo_root = REPO_ROOT.resolve()
        content = readme_path.read_text(encoding="utf-8")

        broken_refs: list[str] = []
        for line_no, line in _iter_non_fenced_lines(content):
            cleaned = _INLINE_CODE_RE.sub("", line)
            for match in _MD_LINK_RE.finditer(cleaned):
                target = _extract_link_target(match.group(1))
                if not target or target.startswith(_IGNORED_LINK_PREFIXES):
                    continue
                path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
                if not path_part:
                    continue
                resolved = (readme_path.parent / path_part).resolve()
                if not resolved.exists():
                    broken_refs.append(f"README.md:{line_no}: missing link target '{target}'")
                elif repo_root not in resolved.parents and resolved != repo_root:
                    broken_refs.append(f"README.md:{line_no}: link escapes repo root '{target}'")

            for match in _HTML_IMG_SRC_RE.finditer(cleaned):
                src = (match.group(1) or match.group(2) or "").strip()
                if not src or src.startswith(_IGNORED_IMG_PREFIXES):
                    continue
                path_part = unquote(src.split("#", 1)[0].split("?", 1)[0])
                if not path_part:
                    continue
                resolved = (readme_path.parent / path_part).resolve()
                if not resolved.is_file():
                    broken_refs.append(f"README.md:{line_no}: missing image asset '{src}'")
                elif repo_root not in resolved.parents and resolved != repo_root:
                    broken_refs.append(f"README.md:{line_no}: image escapes repo root '{src}'")

        self.assertEqual(
            broken_refs,
            [],
            "Broken or escaping README.md links/assets:\n" + "\n".join(broken_refs),
        )

    def test_antislop_compliance_across_skills(self) -> None:
        lint_antislop_text = _load_lint_antislop_text()
        skill_mds = sorted(SKILLS_DIR.glob("*/SKILL.md"))
        ref_mds = sorted(SKILLS_DIR.glob("*/references/*.md"))
        readme_path = REPO_ROOT / "README.md"
        self.assertEqual(len(skill_mds), 4, f"Expected 4 SKILL.md files, found {len(skill_mds)}")
        self.assertEqual(len(ref_mds), 15, f"Expected 15 reference docs, found {len(ref_mds)}")
        self.assertTrue(readme_path.is_file(), f"Missing {readme_path}")

        targets = skill_mds + ref_mds + [readme_path]
        all_violations: list[str] = []
        for md_path in targets:
            text = md_path.read_text(encoding="utf-8")
            violations = lint_antislop_text(text)
            rel = md_path.relative_to(REPO_ROOT)
            for item in violations:
                all_violations.append(
                    f"{rel}:{item['line']} [{item['rule']}/{item['code']}]: {item['message']}"
                )
        self.assertEqual(
            all_violations,
            [],
            "Antislop violations in skill docs and README.md:\n" + "\n".join(all_violations),
        )


if __name__ == "__main__":
    unittest.main()
