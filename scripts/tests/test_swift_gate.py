"""The Swift structure gate must fail on real breakage, or it is decoration.

Each case copies the real iOS sources into a scratch tree, introduces exactly one defect, and
asserts the gate reports it. The positive case asserts the untouched tree still passes, so a gate
that fails everything cannot look strict.
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "check_swift_structure.py"
SOURCES = ROOT / "apps" / "ios" / "SereinChat"


class IOSWorkflowCoverageTests(unittest.TestCase):
    def test_manual_diagnostic_builds_both_ios_configurations_with_native_framework(self):
        workflow = (ROOT / ".github/workflows/ios-simulator-diagnostic.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("runs-on: macos-15", workflow)
        self.assertIn("bash scripts/build_native_core.sh ios", workflow)
        self.assertIn("for configuration in Debug Release", workflow)
        self.assertIn("generic/platform=iOS Simulator", workflow)
        self.assertIn("CODE_SIGNING_ALLOWED=NO build", workflow)


class SwiftStructureGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.tree = self.tmp / "apps" / "ios" / "SereinChat"
        shutil.copytree(SOURCES, self.tree)
        self.script = self.tmp / "scripts" / "check_swift_structure.py"
        self.script.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(GATE, self.script)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_gate(self):
        return subprocess.run(
            [sys.executable, str(self.script)],
            capture_output=True,
            text=True,
        )

    def test_the_real_sources_pass(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Swift structure check passed", result.stdout)

    def test_an_unclosed_brace_is_caught(self):
        target = self.tree / "SereinWakeUpRouter.swift"
        target.write_text(target.read_text(encoding="utf-8").replace("    func detach(", "    func detach(", 1).replace("        if self.conversation === conversation { self.conversation = nil }\n    }", "        if self.conversation === conversation { self.conversation = nil }\n", 1), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unclosed", result.stderr)

    def test_a_call_to_a_member_that_does_not_exist_is_caught(self):
        (self.tree / "Extra.swift").write_text(
            "import Foundation\nfinal class Extra { func go() { SereinWakeUpRouter.shared.noSuchEntryPoint() } }\n",
            encoding="utf-8",
        )
        result = self.run_gate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("SereinWakeUpRouter.shared.noSuchEntryPoint is not declared", result.stderr)

    def test_ownership_modifiers_do_not_hide_members(self):
        (self.tree / "Ownership.swift").write_text(
            "final class SereinOwnershipFixture {\n"
            "    static weak var current: SereinOwnershipFixture?\n"
            "    unowned var owner: SereinOwnershipFixture\n"
            "    lazy var ready = true\n"
            "    init(owner: SereinOwnershipFixture) { self.owner = owner }\n"
            "    func check() { _ = SereinOwnershipFixture.current }\n"
            "}\n",
            encoding="utf-8",
        )
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_redeclared_top_level_type_is_caught(self):
        (self.tree / "Duplicate.swift").write_text(
            "import Foundation\nfinal class SereinWakeUpRouter { }\n", encoding="utf-8"
        )
        result = self.run_gate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("already declared", result.stderr)

    def test_a_nested_type_with_the_same_name_is_not_a_redeclaration(self):
        # This was a false positive in the first version of the gate: two `enum Phase` nested in
        # two different classes are legal Swift.
        (self.tree / "Nested.swift").write_text(
            "import Foundation\nfinal class One { enum Phase { case a } }\nfinal class Two { enum Phase { case b } }\n",
            encoding="utf-8",
        )
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_an_unterminated_if_block_is_caught(self):
        (self.tree / "Conditional.swift").write_text(
            "import Foundation\n#if DEBUG\nfinal class DebugOnly { }\n", encoding="utf-8"
        )
        result = self.run_gate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("#if", result.stderr)

    def test_an_unknown_serein_type_member_is_caught(self):
        (self.tree / "BadTypeMember.swift").write_text(
            "import Foundation\nfinal class BadTypeMember { func run() { _ = SereinCoreBridge.nonExistentHelper() } }\n",
            encoding="utf-8",
        )
        result = self.run_gate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("SereinCoreBridge.nonExistentHelper is not declared", result.stderr)

    def test_c_ffi_arity_mismatch_and_missing_pbxproj_source_are_caught(self):
        header_dst = self.tmp / "crates" / "serein-core" / "include" / "serein_core.h"
        header_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "crates" / "serein-core" / "include" / "serein_core.h", header_dst)
        pbx_dst = self.tmp / "apps" / "ios" / "SereinChat.xcodeproj" / "project.pbxproj"
        pbx_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "apps" / "ios" / "SereinChat.xcodeproj" / "project.pbxproj", pbx_dst)

        # Clean copy with both header and pbxproj must pass
        clean_res = self.run_gate()
        self.assertEqual(clean_res.returncode, 0, clean_res.stderr)

        # Adding an unreferenced Swift file that also calls serein_core_version with 1 arg fails both checks
        (self.tree / "UnlistedFfi.swift").write_text(
            "import Foundation\nfinal class UnlistedFfi { func bad() { _ = serein_core_version(1) } }\n",
            encoding="utf-8",
        )
        bad_res = self.run_gate()
        self.assertEqual(bad_res.returncode, 1)
        self.assertIn("serein_core_version' passes 1 argument(s), serein_core.h expects 0", bad_res.stderr)
        self.assertIn("UnlistedFfi.swift: missing from Xcode project sources", bad_res.stderr)


if __name__ == "__main__":
    unittest.main()
