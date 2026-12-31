from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SEMGREP_DIR = REPO_ROOT / "skills" / "bullet-audit" / "assets" / "semgrep"
SEMGREP_FILES = ("android.yaml", "ios.yaml", "flutter.yaml", "react-native-capacitor.yaml")

VALID_SEVERITIES = {"ERROR", "WARNING", "INFO"}
VALID_FIXABILITY = {
    "tier-1-auto",
    "tier-2-guided",
    "tier-3-human",
    "binary-only-advisory",
}
PATTERN_KEYS = {
    "pattern",
    "patterns",
    "pattern-either",
    "pattern-regex",
    "pattern-sinks",
}


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_semgrep_rules_stdlib(text: str) -> list[dict[str, object]]:
    """Minimal pure-stdlib structural parser for Semgrep YAML rule files."""
    lines = text.splitlines()
    found_rules_key = False
    rules: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    section: str | None = None
    section_indent = 0
    block_key: str | None = None
    block_indent = 0
    block_lines: list[str] = []

    def flush_block() -> None:
        nonlocal block_key, block_lines
        if current is not None and block_key is not None:
            current[block_key] = "\n".join(block_lines).strip()
        block_key = None
        block_lines = []

    for raw_line in lines:
        if block_key is not None:
            stripped = raw_line.strip()
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if stripped == "" or indent > block_indent:
                block_lines.append(stripped)
                continue
            flush_block()

        cleaned = _strip_inline_comment(raw_line)
        if not cleaned.strip():
            continue

        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if indent == 0:
            if stripped == "rules:":
                found_rules_key = True
                continue
            raise ValueError(f"Unexpected top-level YAML key: {stripped!r}")

        if not found_rules_key:
            raise ValueError("Entries appeared before top-level 'rules:' key")

        if indent == 2 and stripped.startswith("- "):
            if current is not None:
                rules.append(current)
            current = {"metadata": {}, "languages": [], "_pattern_keys": set()}
            section = None
            first = stripped[2:].strip()
            if ":" in first:
                k, v = first.split(":", 1)
                current[k.strip()] = _strip_quotes(v)
            continue

        if current is None:
            raise ValueError(f"Unexpected indented content before first rule: {stripped!r}")

        if indent == 4 and ":" in stripped:
            section = None
            key, rest = stripped.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            if key in PATTERN_KEYS:
                current["_pattern_keys"].add(key)  # type: ignore[union-attr]
            if key == "metadata" and rest == "":
                section = "metadata"
                section_indent = indent
                continue
            if key == "languages":
                if rest.startswith("[") and rest.endswith("]"):
                    items = [
                        _strip_quotes(item)
                        for item in rest[1:-1].split(",")
                        if item.strip()
                    ]
                    current["languages"] = items
                else:
                    section = "languages"
                    section_indent = indent
                continue
            if rest in ("|", "|-", ">", ">-"):
                block_key = key
                block_indent = indent
                block_lines = []
                continue
            current[key] = _strip_quotes(rest)
            continue

        if section == "metadata" and indent > section_indent and ":" in stripped:
            key, rest = stripped.split(":", 1)
            meta = current["metadata"]
            assert isinstance(meta, dict)
            rest = rest.strip()
            if rest.startswith("[") and rest.endswith("]"):
                meta[key.strip()] = [
                    _strip_quotes(item) for item in rest[1:-1].split(",") if item.strip()
                ]
            else:
                meta[key.strip()] = _strip_quotes(rest)
            continue

        if section == "languages" and indent > section_indent and stripped.startswith("- "):
            langs = current["languages"]
            assert isinstance(langs, list)
            langs.append(_strip_quotes(stripped[2:]))
            continue

    flush_block()
    if current is not None:
        rules.append(current)

    if not found_rules_key:
        raise ValueError("Missing top-level 'rules:' key")
    return rules


class TestSemgrepRules(unittest.TestCase):
    def test_rules_structure_and_metadata(self) -> None:
        for filename in SEMGREP_FILES:
            path = SEMGREP_DIR / filename
            self.assertTrue(path.is_file(), f"Missing Semgrep ruleset: {path}")
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", content, f"Em dash found in {filename}")

            rules = _parse_semgrep_rules_stdlib(content)
            self.assertGreaterEqual(
                len(rules),
                6,
                f"{filename} must define at least 6 rules, found {len(rules)}",
            )

            seen_ids: set[str] = set()
            for rule in rules:
                rule_id = rule.get("id")
                self.assertIsInstance(rule_id, str)
                assert isinstance(rule_id, str)
                self.assertTrue(rule_id, f"Empty rule id in {filename}")
                self.assertNotIn(rule_id, seen_ids, f"Duplicate rule id {rule_id}")
                seen_ids.add(rule_id)

                severity = rule.get("severity")
                self.assertIn(
                    severity,
                    VALID_SEVERITIES,
                    f"Invalid severity {severity!r} in {rule_id}",
                )

                languages = rule.get("languages")
                self.assertIsInstance(languages, list)
                assert isinstance(languages, list)
                self.assertGreater(
                    len(languages), 0, f"Empty languages list in {rule_id}"
                )

                message = rule.get("message")
                self.assertIsInstance(message, str)
                assert isinstance(message, str)
                self.assertGreater(len(message), 10, f"Message too short in {rule_id}")

                pattern_keys = rule.get("_pattern_keys")
                self.assertTrue(
                    bool(pattern_keys),
                    f"Rule {rule_id} missing pattern directive",
                )

                meta = rule.get("metadata")
                self.assertIsInstance(meta, dict)
                assert isinstance(meta, dict)

                masvs = str(meta.get("masvs", ""))
                self.assertRegex(
                    masvs,
                    r"^MASVS-[A-Z]+-\d+$",
                    f"Invalid metadata.masvs {masvs!r} in {rule_id}",
                )

                maswe = str(meta.get("maswe", ""))
                self.assertRegex(
                    maswe,
                    r"^MASWE-\d{4}$",
                    f"Invalid metadata.maswe {maswe!r} in {rule_id}",
                )

                cwe = meta.get("cwe")
                if isinstance(cwe, list):
                    self.assertGreater(len(cwe), 0, f"Empty metadata.cwe in {rule_id}")
                    cwe_check = str(cwe[0])
                else:
                    cwe_check = str(cwe or "")
                self.assertRegex(
                    cwe_check,
                    r"^CWE-\d+",
                    f"Invalid metadata.cwe {cwe!r} in {rule_id}",
                )

                fixability = str(meta.get("fixability", ""))
                self.assertIn(
                    fixability,
                    VALID_FIXABILITY,
                    f"Invalid metadata.fixability {fixability!r} in {rule_id}",
                )

    def _extract_rule_blocks(self, filename: str) -> dict[str, str]:
        text = (SEMGREP_DIR / filename).read_text(encoding="utf-8")
        parts = re.split(r"(?m)^  - id:\s*", text)
        blocks: dict[str, str] = {}
        for part in parts[1:]:
            rule_id, _, body = part.partition("\n")
            blocks[rule_id.strip()] = body
        return blocks

    def test_review_regressions_flutter_backend_and_regexes(self) -> None:
        flutter_text = (SEMGREP_DIR / "flutter.yaml").read_text(encoding="utf-8")
        self.assertNotIn("Tink", flutter_text)
        android_text = (SEMGREP_DIR / "android.yaml").read_text(encoding="utf-8")
        self.assertIn("datastore-tink", android_text)

        flutter_blocks = self._extract_rule_blocks("flutter.yaml")
        for rid in (
            "bullet-flutter-deprecated-encrypted-shared-preferences",
            "bullet-flutter-shared-preferences-sensitive-key",
        ):
            self.assertIn("RSA-OAEP", flutter_blocks[rid])
            self.assertIn("AES-GCM", flutter_blocks[rid])

        sp_block = flutter_blocks["bullet-flutter-shared-preferences-sensitive-key"]
        match = re.search(r"pattern-regex:\s*'([^']*(?:''[^']*)*)'", sp_block)
        self.assertIsNotNone(match)
        assert match is not None
        sp_regex = re.compile(match.group(1).replace("''", "'"))
        for sample in (
            ".setString('accessToken', v)",
            '.setString("refreshToken", v)',
            ".setString('apiKey', v)",
            ".setString('userPassword', v)",
            ".setString('jwtToken', v)",
            ".setString('session_id', v)",
        ):
            self.assertRegex(sample, sp_regex)
        self.assertNotRegex(".setString('themeMode', 'dark')", sp_regex)

        migrate_block = flutter_blocks[
            "bullet-flutter-secure-storage-missing-migrate-with-backup"
        ]
        self.assertIn("pattern: AndroidOptions(...)", migrate_block)
        self.assertIn(
            "pattern-not: 'AndroidOptions(..., migrateWithBackup: true, ...)'",
            migrate_block,
        )
        self.assertNotIn("[^)]*", migrate_block)

    def test_review_regressions_ios_scoping_and_guard(self) -> None:
        ios_blocks = self._extract_rule_blocks("ios.yaml")

        ud_block = ios_blocks["bullet-ios-userdefaults-sensitive-data"]
        self.assertIn("UserDefaults.standard.set($VAL, forKey: $KEY)", ud_block)
        self.assertIn("UserDefaults(...).set($VAL, forKey: $KEY)", ud_block)
        self.assertIn("let $UD = UserDefaults.standard", ud_block)
        self.assertIn("let $UD: UserDefaults", ud_block)
        self.assertNotRegex(
            ud_block,
            r"(?m)^          - pattern: \$UD\.set\(\$VAL, forKey: \$KEY\)$",
        )
        match = re.search(r"regex:\s*'([^']*)'", ud_block)
        self.assertIsNotNone(match)
        assert match is not None
        key_regex = re.compile(match.group(1))
        for sensitive in (
            '"access_token"',
            '"authToken"',
            '"auth_key"',
            '"authorization"',
            '"bearer"',
            '"auth"',
            '"apiKey"',
            '"password"',
            '"jwt"',
        ):
            self.assertRegex(sensitive, key_regex)
        for benign in ('"author"', '"authorName"', '"darkMode"'):
            self.assertNotRegex(benign, key_regex)

        tls_block = ios_blocks["bullet-ios-urlsession-trust-bypass"]
        self.assertIn("guard SecTrustEvaluateWithError($TRUST, ...) else", tls_block)
        self.assertIn("guard ..., SecTrustEvaluateWithError($TRUST, ...) else", tls_block)
        # Ensure guard else failure branches are explicitly flagged (not suppressed)
        self.assertRegex(
            tls_block,
            r"- pattern-inside: \|\n\s+guard SecTrustEvaluateWithError\(\$TRUST, \.\.\.\) else \{",
        )
        self.assertRegex(
            tls_block,
            r"- pattern-inside: \|\n\s+guard \.\.\., SecTrustEvaluateWithError\(\$TRUST, \.\.\.\) else \{",
        )
        # Ensure let $OK outside `if $OK { ... }` is explicitly flagged
        self.assertRegex(
            tls_block,
            r"- patterns:\n\s+- pattern-inside: \|\n\s+let \$OK = SecTrustEvaluateWithError\(\$TRUST, \.\.\.\)\n\s+\.\.\.\n\s+- pattern-not-inside: \|\n\s+if \$OK \{",
        )

    def test_review_regressions_android_biometric_and_pending_intent(self) -> None:
        android_blocks = self._extract_rule_blocks("android.yaml")

        bio_block = android_blocks["bullet-android-biometric-prompt-no-crypto-object"]
        self.assertIn("metavariable-type:", bio_block)
        self.assertIn("androidx.biometric.BiometricPrompt", bio_block)
        self.assertIn("android.hardware.biometrics.BiometricPrompt", bio_block)
        self.assertNotRegex(bio_block, r"(?m)^    pattern: \$PROMPT\.authenticate")

        pi_block = android_blocks["bullet-android-pending-intent-mutable-or-unflagged"]
        self.assertGreaterEqual(
            pi_block.count("$FLAGS, ...)"),
            8,
            "Both PendingIntent branches must cover 4-arg and 5-arg overloads",
        )
        self.assertIn("FLAG_MUTABLE", pi_block)
        self.assertIn("FLAG_IMMUTABLE", pi_block)
        self.assertIn("<... FLAG_IMMUTABLE ...>, ...", pi_block)
        self.assertIn("<... PendingIntent.FLAG_IMMUTABLE ...>, ...", pi_block)

    def test_semgrep_cli_validation(self) -> None:
        semgrep_bin = shutil.which("semgrep")
        if semgrep_bin is None:
            self.skipTest("semgrep CLI not installed on host")

        for filename in SEMGREP_FILES:
            path = SEMGREP_DIR / filename
            proc = subprocess.run(
                [semgrep_bin, "--validate", "--config", str(path)],
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "SEMGREP_SEND_METRICS": "off"},
            )
            combined = f"{proc.stdout}\n{proc.stderr}"
            if proc.returncode != 0 and "ca-certs: empty trust anchors" in combined:
                self.skipTest("Semgrep CA trust store blocked by sandbox")
            self.assertEqual(
                proc.returncode,
                0,
                f"semgrep --validate failed for {filename}:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_live_taint_and_precision_regressions(self) -> None:
        semgrep_bin = shutil.which("semgrep")
        if semgrep_bin is None:
            self.skipTest("semgrep CLI not installed on host")

        import json
        import tempfile

        def run_pack(filename: str, target_file: Path) -> set[str]:
            proc = subprocess.run(
                [
                    semgrep_bin,
                    "--config",
                    str(SEMGREP_DIR / filename),
                    "--json",
                    "--metrics=off",
                    "--no-git-ignore",
                    str(target_file),
                ],
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "SEMGREP_SEND_METRICS": "off"},
            )
            combined = f"{proc.stdout}\n{proc.stderr}"
            if proc.returncode != 0 and "ca-certs: empty trust anchors" in combined:
                self.skipTest("Semgrep CA trust store blocked by sandbox")
            self.assertEqual(proc.returncode, 0, f"semgrep failed for {filename}:\n{combined}")
            data = json.loads(proc.stdout)
            return {r["check_id"].split(".")[-1] for r in (data.get("results") or [])}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Android positive: Intent redirection, deeplink->WebView, ZipEntry zip slip, SslErrorHandler.proceed
            android_pos = root / "Vuln.java"
            android_pos.write_text(
                """
import android.app.Activity;
import android.content.Intent;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.net.http.SslError;
import java.io.File;
import java.io.FileOutputStream;
import java.util.zip.ZipEntry;
class Vuln extends Activity {
  void f(WebView wv, ZipEntry entry, File dir) throws Exception {
    Intent next = getIntent().getParcelableExtra("n");
    startActivity(next);
    wv.loadUrl(getIntent().getDataString());
    new FileOutputStream(new File(dir, entry.getName()));
  }
  void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) {
    handler.proceed();
  }
}
""",
                encoding="utf-8",
            )
            pos_ids = run_pack("android.yaml", android_pos)
            self.assertIn("bullet-android-intent-redirection-taint", pos_ids)
            self.assertIn("bullet-android-deeplink-to-webview-taint", pos_ids)
            self.assertIn("bullet-android-zip-slip-taint", pos_ids)
            self.assertIn("bullet-android-webview-ssl-error-proceed", pos_ids)

            # Android negative: File.getName() (not ZipEntry), sanitized canonicalPath, unrelated obj.proceed()
            android_neg = root / "Safe.java"
            android_neg.write_text(
                """
import java.io.File;
import java.io.FileOutputStream;
import java.util.zip.ZipEntry;
class Safe {
  void f(File f, ZipEntry entry, File dir, Other obj) throws Exception {
    new File(dir, f.getName());
    String safe = new File(dir, entry.getName()).getCanonicalPath();
    if (!safe.startsWith(dir.getCanonicalPath() + File.separator)) return;
    new FileOutputStream(safe);
    obj.proceed();
  }
}
class Other { void proceed() {} }
""",
                encoding="utf-8",
            )
            neg_ids = run_pack("android.yaml", android_neg)
            self.assertNotIn("bullet-android-zip-slip-taint", neg_ids)
            self.assertNotIn("bullet-android-webview-ssl-error-proceed", neg_ids)

            # iOS precision: WKWebView userContentController.add vs generic store.add
            ios_file = root / "Bridge.swift"
            ios_file.write_text(
                """
import WebKit
func setup(config: WKWebViewConfiguration, handler: WKScriptMessageHandler, store: MyStore) {
  config.userContentController.add(handler, name: "bridge")
}
func safe(store: MyStore, item: String) {
  store.add(item, name: "x")
}
""",
                encoding="utf-8",
            )
            ios_ids = run_pack("ios.yaml", ios_file)
            self.assertIn("bullet-ios-wkwebview-js-bridge", ios_ids)

            ios_neg = root / "SafeStore.swift"
            ios_neg.write_text(
                """
func safe(store: MyStore, item: String) {
  store.add(item, name: "x")
}
""",
                encoding="utf-8",
            )
            self.assertNotIn("bullet-ios-wkwebview-js-bridge", run_pack("ios.yaml", ios_neg))

            # React Native: deeplink taint + AsyncStorage sensitive key
            rn_file = root / "App.js"
            rn_file.write_text(
                """
async function handle(token) {
  await AsyncStorage.setItem("access_token", token);
  const url = await Linking.getInitialURL();
  Linking.openURL(url);
}
""",
                encoding="utf-8",
            )
            rn_ids = run_pack("react-native-capacitor.yaml", rn_file)
            self.assertIn("bullet-rn-async-storage-sensitive", rn_ids)
            self.assertIn("bullet-rn-deeplink-unvalidated-taint", rn_ids)


if __name__ == "__main__":
    unittest.main()
