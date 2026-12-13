"""End-to-end tests for IFS Lens using spec-faithful fixtures."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

import mkfixture  # noqa: E402
from ifslens import buildfile as bf_mod  # noqa: E402
from ifslens import compare as cmp_mod  # noqa: E402
from ifslens import script as script_mod  # noqa: E402
from ifslens import validate as val_mod  # noqa: E402
from ifslens.ifs import parse_image  # noqa: E402


class FixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=True)))
        cls.broken = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=False)))
        cls.good_zlib = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=True), compression="zlib"))

    def test_startup_header(self):
        sh = self.good.startup
        self.assertIsNotNone(sh)
        self.assertEqual(sh.machine, 62)
        self.assertEqual(sh.compression_name, "none")
        self.assertTrue(sh.virtual)
        self.assertEqual(sh.stored_size, self.good.file_size)

    def test_entries(self):
        paths = {e.path for e in self.good.entries}
        for expected in ["proc/boot/procnto-smp-instr", "proc/boot/.script",
                         "proc/boot/libc.so.6", "dev/ser1", "etc/syslog.conf"]:
            self.assertIn(expected, paths)
        link = self.good.by_path("proc/boot/libc.so")
        self.assertEqual(link.kind, "symlink")
        self.assertEqual(link.sym_target, "libc.so.6")
        dev = self.good.by_path("dev/ser1")
        self.assertEqual(dev.kind, "char-device")

    def test_bootstrap_flags(self):
        procnto = self.good.by_path("proc/boot/procnto-smp-instr")
        self.assertTrue(procnto.is_bootstrap)
        self.assertEqual(self.good.header.boot_ino[0], procnto.ino)
        script = self.good.by_path("proc/boot/.script")
        self.assertEqual(self.good.header.script_ino, script.ino)

    def test_checksums(self):
        self.assertEqual(self.good.stored_image_cksum,
                         self.good.computed_image_cksum)
        self.assertEqual(self.good.stored_startup_cksum,
                         self.good.computed_startup_cksum)

    def test_script_decode(self):
        entry = self.good.by_path("proc/boot/.script")
        cmds = script_mod.decode_script(self.good.file_bytes(entry))
        self.assertEqual([c.type_name for c in cmds],
                         ["display_msg", "external", "waitfor", "external"])
        ext = cmds[1]
        self.assertEqual(ext.command, "/proc/boot/devc-ser8250")
        self.assertEqual(ext.argv, ["devc-ser8250"])
        self.assertEqual(ext.env, ["PATH=/proc/boot"])
        self.assertTrue(ext.background)
        self.assertEqual(ext.priority, 10)
        self.assertEqual(cmds[2].target, "/dev/ser1")
        self.assertAlmostEqual(cmds[2].timeout_s, 5.0)

    def test_good_is_bootable(self):
        findings = val_mod.validate(self.good)
        errors = [f for f in findings if f.severity == "error"]
        self.assertEqual(errors, [], f"unexpected errors: {errors}")
        self.assertEqual(val_mod.verdict(findings), "BOOTABLE")

    def test_broken_is_not_bootable(self):
        findings = val_mod.validate(self.broken)
        self.assertEqual(val_mod.verdict(findings), "NOT BOOTABLE")
        elf2 = [f for f in findings if f.rule == "ELF-2"]
        self.assertTrue(any("libc.so.6" in f.message for f in elf2))
        link1 = [f for f in findings if f.rule == "LINK-1"]
        self.assertTrue(any(f.subject == "proc/boot/libc.so" for f in link1))

    def test_zlib_image(self):
        self.assertEqual(self.good_zlib.startup.compression_name, "zlib")
        self.assertEqual(len(self.good_zlib.entries), len(self.good.entries))
        findings = val_mod.validate(self.good_zlib)
        self.assertEqual(val_mod.verdict(findings), "BOOTABLE")

    def test_cli_check_exit_codes(self):
        fx = REPO / "tests" / "fixtures"
        mkfixture.main(str(fx))
        for name, code in [("good.ifs", 0), ("broken.ifs", 1)]:
            proc = subprocess.run(
                [sys.executable, "-m", "ifslens", "check", str(fx / name)],
                cwd=REPO, capture_output=True, text=True)
            self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)


class BuildfileTest(unittest.TestCase):
    def test_sample_buildfile(self):
        text = (REPO / "examples" / "x86_64-generic.build").read_text()
        bf = bf_mod.parse_buildfile(text)
        self.assertIsNotNone(bf.bootstrap)
        boot_lines = [l.strip() for l in bf.bootstrap.inline if l.strip()]
        self.assertTrue(any("startup-x86-bios" in l for l in boot_lines))
        self.assertTrue(any("procnto-smp-instr" in l for l in boot_lines))
        self.assertIsNotNone(bf.script)
        cmds = bf.script_commands()
        self.assertIn("devc-ser8250", cmds)
        self.assertIn("esh", cmds)
        self.assertIn("waitfor", cmds)
        self.assertIn("QNX_TARGET", bf.variables)
        paths = {e.image_path for e in bf.entries}
        self.assertIn("libc.so.6", paths)


class DiffTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=True)))
        cls.broken = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=False)))

    def test_identical_images_have_no_differences(self):
        result = cmp_mod.diff_images(self.good, self.good)
        self.assertFalse(result["has_differences"])
        self.assertEqual(result["summary"]["added"], 0)
        self.assertEqual(result["summary"]["removed"], 0)
        self.assertFalse(result["boot_sequence"]["changed"])
        self.assertFalse(result["checksums"]["image"]["changed"])

    def test_removed_library_and_checksum_change(self):
        result = cmp_mod.diff_images(self.good, self.broken)
        self.assertTrue(result["has_differences"])
        self.assertEqual([e["path"] for e in result["removed"]],
                         ["proc/boot/libc.so.6"])
        self.assertEqual(result["added"], [])
        self.assertTrue(result["checksums"]["image"]["changed"])
        self.assertFalse(result["boot_sequence"]["changed"])
        reverse = cmp_mod.diff_images(self.broken, self.good)
        self.assertEqual([e["path"] for e in reverse["added"]],
                         ["proc/boot/libc.so.6"])

    def test_resized_repermissioned_and_content_changes(self):
        files = mkfixture.fixture_files(with_libc=True)
        for f in files:
            if f["path"] == "etc/syslog.conf":
                f["data"] = f["data"] + b"extra line\n"
                f["mode"] = 0o100600
            if f["path"] == "proc/boot/libc.so":
                f["target"] = "libc.so.6.1"
        other = parse_image(mkfixture.build_ifs(files))
        result = cmp_mod.diff_images(self.good, other)
        changed = {c["path"]: c for c in result["changed"]}
        syslog = changed["etc/syslog.conf"]
        self.assertIn("resized", syslog["changes"])
        self.assertIn("re-permissioned", syslog["changes"])
        self.assertIn("content", syslog["changes"])
        self.assertEqual(syslog["old"]["perms"], "0644")
        self.assertEqual(syslog["new"]["perms"], "0600")
        self.assertIn("symlink-target",
                      changed["proc/boot/libc.so"]["changes"])

    def test_boot_sequence_change(self):
        files = mkfixture.fixture_files(with_libc=True)
        commands = [dict(c) for c in mkfixture.SCRIPT_COMMANDS]
        commands[2] = {"type": "waitfor", "target": "/dev/ser1",
                       "checks": 100}
        for f in files:
            if f["path"] == "proc/boot/.script":
                f["data"] = mkfixture.compile_script_exact(commands)
        other = parse_image(mkfixture.build_ifs(files))
        result = cmp_mod.diff_images(self.good, other)
        self.assertTrue(result["boot_sequence"]["changed"])
        self.assertTrue(any("waitfor 10.0" in line
                            for line in result["boot_sequence"]["diff"]))

    def test_cli_diff_exit_codes_and_json(self):
        fx = REPO / "tests" / "fixtures"
        mkfixture.main(str(fx))

        def run(*argv):
            return subprocess.run(
                [sys.executable, "-m", "ifslens", *argv],
                cwd=REPO, capture_output=True, text=True)

        same = run("diff", str(fx / "good.ifs"), str(fx / "good.ifs"))
        self.assertEqual(same.returncode, 0, same.stdout + same.stderr)
        differ = run("diff", "--json", str(fx / "good.ifs"),
                     str(fx / "broken.ifs"))
        self.assertEqual(differ.returncode, 1, differ.stdout + differ.stderr)
        payload = json.loads(differ.stdout)
        self.assertTrue(payload["has_differences"])
        self.assertEqual(payload["removed"][0]["path"],
                         "proc/boot/libc.so.6")
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "junk.ifs"
            junk.write_bytes(b"not an ifs image")
            bad = run("diff", str(fx / "good.ifs"), str(junk))
            self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)


class XrefTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=True)))
        cls.broken = parse_image(mkfixture.build_ifs(
            mkfixture.fixture_files(with_libc=False)))
        text = (REPO / "examples" / "x86_64-generic.build").read_text()
        cls.bf = bf_mod.parse_buildfile(text)

    def test_prefix_resolution_and_predicted_manifest(self):
        predicted = [p["path"] for p in self.bf.predicted_manifest()]
        for expected in ["proc/boot/procnto-smp-instr",
                         "proc/boot/libc.so.6", "proc/boot/.script",
                         "dev/ser1", "usr/lib/ldqnx-64.so.2",
                         "etc/syslog.conf"]:
            self.assertIn(expected, predicted)
        # the startup program is not an imagefs entry
        self.assertNotIn("proc/boot/startup-x86-bios", predicted)
        self.assertEqual(self.bf.duplicates(), [])

    def test_xref_good_image_reports_only_extra_console(self):
        result = cmp_mod.xref_buildfile(self.bf, self.good)
        self.assertEqual(result["missing"], [])
        self.assertEqual([e["path"] for e in result["extra"]],
                         ["dev/console"])
        self.assertEqual(result["summary"]["matched"], 10)
        self.assertFalse(result["match"])

    def test_xref_broken_image_reports_missing_libc(self):
        result = cmp_mod.xref_buildfile(self.bf, self.broken)
        self.assertEqual([p["path"] for p in result["missing"]],
                         ["proc/boot/libc.so.6"])
        self.assertFalse(result["match"])

    def test_xref_exact_match_and_cli_exit_codes(self):
        text = (REPO / "examples" / "x86_64-generic.build").read_text()
        text += "\n[prefix=/dev]\nconsole=/dev/ser1\n"
        bf = bf_mod.parse_buildfile(text)
        result = cmp_mod.xref_buildfile(bf, self.good)
        self.assertTrue(result["match"], result)

        fx = REPO / "tests" / "fixtures"
        mkfixture.main(str(fx))
        build = str(REPO / "examples" / "x86_64-generic.build")

        def run(*argv):
            return subprocess.run(
                [sys.executable, "-m", "ifslens", *argv],
                cwd=REPO, capture_output=True, text=True)

        mismatch = run("xref", "--json", build, str(fx / "broken.ifs"))
        self.assertEqual(mismatch.returncode, 1,
                         mismatch.stdout + mismatch.stderr)
        payload = json.loads(mismatch.stdout)
        self.assertEqual(payload["missing"][0]["path"],
                         "proc/boot/libc.so.6")
        bad = run("xref", build, str(fx / "does-not-exist.ifs"))
        self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            exact = Path(tmp) / "exact.build"
            exact.write_text(text)
            ok = run("xref", str(exact), str(fx / "good.ifs"))
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("Verdict: MATCH", ok.stdout)


if __name__ == "__main__":
    unittest.main()
