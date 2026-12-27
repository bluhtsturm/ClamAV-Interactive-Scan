#!/usr/bin/env python3
"""Regression tests for both language versions.

    python3 tests/run_tests.py            all tests
    python3 tests/run_tests.py quarantine only tests with this in their name

Every test runs the real script in a temp directory of its own. Scanner,
package manager, sudo and systemd are replaced by small stand-ins, so nothing
on the system is touched. The stand-ins print the lines that ClamAV 1.5
prints. Needs GNU find, util-linux "script" and a normal user (not root).
"""

import os
import re
import stat
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

TEXT = {
    "de": dict(
        yes="j", clean="Ergebnis: sauber", found="Ergebnis: Schadsoftware gefunden",
        incomplete="Ergebnis: unvollständig", failed="Ergebnis: fehlgeschlagen",
        scanned="Geprüfte Dateien:", hits="Funde:", errors="Lesefehler:",
        nothing="Nichts zu scannen", list_failed="Erfassen der Dateien ist fehlgeschlagen",
        saved="gesichert unter: ", not_saved="konnte NICHT gesichert werden",
        stopped="Stehengeblieben bei: ", back="läuft wieder", stays_off="bleibt aus",
        report_only="es wird nur gemeldet", pseudo="wird nicht gescannt", newline="Zeilenumbruch im Namen",
        lost="ohne Status endeten", vanished="Verschwunden:", unmounted="Dateisystem während des Scans ausgehängt",
        above="nicht geprüft: ", huge="für ClamAV zu groß", limit="clamd prüft nur Dateien bis", limited="nicht vollständig geprüft",
        assumed="angenommen werden 25 MB", stale="gelten erst nach einem Neustart", not_moved="nicht verschoben oder gelöscht:",
        code="Exit-Code des Scanners",
    ),
    "en": dict(
        yes="y", clean="Result: clean", found="Result: malware found",
        incomplete="Result: incomplete", failed="Result: failed",
        scanned="Files scanned:", hits="Detections:", errors="Read errors:",
        nothing="Nothing to scan", list_failed="Collecting the files failed",
        saved="saved to: ", not_saved="could NOT be saved",
        stopped="Stopped at: ", back="is running again", stays_off="stays off",
        report_only="reporting only", pseudo="is not scanned", newline="ine break in the name",
        lost="ended without a status", vanished="Vanished:", unmounted="filesystem unmounted during the scan",
        above="not checked: ", huge="too large for ClamAV", limit="clamd only checks files up to", limited="not checked completely",
        assumed="assuming 25 MB", stale="only apply after a restart", not_moved="were not moved or deleted:",
        code="scanner exit code",
    ),
}

# Stand-in for clamscan and clamdscan. Files containing MARKER are "infected".
SCANNER = r"""
[[ $1 == --ping ]] && exit 0
echo "$@" >> "$D/calls"
rc=0; move=""
for a; do
    case $a in --file-list=*) list=${a#*=} ;; --move=*) move=${a#*=} ;; esac
done
cat "$list" >> "$D/paths"
while IFS= read -r p; do
    if grep -q MARKER "$p"; then
        echo "$p: Test.Marker FOUND"; rc=1
        [[ $move ]] && mv "$p" "$move/" && echo "$p: moved to '$move/${p##*/}'"
    else
        echo "$p: OK"
    fi
done < "$list"
printf '\n----------- SCAN SUMMARY -----------\nInfected files: 0\nTime: 0.001 sec (0 m 0 s)\n'
echo "Start Date: 2026:01:01 00:00:00"
exit $rc
"""


class Box:
    """One temp directory with stand-ins, a home and some files to scan."""

    def __init__(self, lang, tmp):
        self.lang, self.d, self.t = lang, Path(tmp).resolve(), TEXT[lang]
        for name in ("bin", "home", "files", "tmp"):
            (self.d / name).mkdir()
        self.home, self.files = self.d / "home", self.d / "files"
        # the limits that Debian and Ubuntu ship
        self.conf("MaxFileSize 25M\nMaxScanSize 100M\nMaxThreads 12\n")
        self.config = {"CLAMD_CONFS": f"( '{self.d}/clamd.conf' )"}
        self.env = dict(
            PATH=f"{self.d}/bin:/usr/bin:/bin", LC_ALL="C.UTF-8", USER="demo",
            HOME=str(self.home), TMPDIR=f"{self.d}/tmp", D=str(self.d),
        )
        self.mock("getent", 'echo "demo:x:123:123::$HOME:/bin/bash"')
        for name in "sudo doas freshclam systemctl findmnt apt dnf pacman zypper clamconf pgrep".split():
            self.mock(name, "exit 1")
        self.mock("clamscan", SCANNER)
        self.mock("clamdscan", SCANNER)

    def mock(self, name, body):
        path = self.d / "bin" / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o700)

    def conf(self, text):
        (self.d / "clamd.conf").write_text(text)

    def add_sized(self, name, size, content="x"):
        """A sparse file, takes up no space even if it is huge."""
        self.add(name, content=content)
        os.truncate(self.files / name, size)

    def add(self, *names, content="x"):
        for name in names:
            path = self.files / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)

    def dialog(self, path="files", action="1", update="n", parallel=False, mounts="n", big="y"):
        """big answers the question about files above clamd's limit; None: it is not asked."""
        yes = self.t["yes"]
        pick = lambda answer: yes if answer == "y" else answer
        scanner = "n\nn\n"
        if parallel:
            scanner = f"{yes}\n1\n" + (f"{pick(big)}\n" if big else "")
        return f"3\n{path}\n{pick(update)}\n{action}\n{scanner}{pick(mounts)}\n"

    def run(self, *dialogs, **kwargs):
        """Runs one session; without dialogs a single scan with these options."""
        source = (REPO / f"antivirus_{self.lang}.sh").read_text()
        for name, value in self.config.items():
            source, n = re.subn(rf"^{name}=.*$", lambda _: f"{name}={value}", source, flags=re.M)
            assert n == 1, name
        script = self.d / "script.sh"
        script.write_text(source)
        text = "".join(dialogs or [self.dialog(**kwargs)]) + "4\n"
        p = subprocess.run(
            ["bash", str(script)], input=text, text=True, errors="replace",
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=self.d, env=self.env, timeout=60,
        )
        self.out = p.stdout
        left = list((self.d / "tmp").iterdir())
        assert not left, f"temp files left behind: {left}"
        return self.out

    def has(self, *keys):
        for key in keys:
            assert self.t[key] in self.out, f"missing: {self.t[key]!r}"

    def lacks(self, *keys):
        for key in keys:
            assert self.t[key] not in self.out, f"unexpected: {self.t[key]!r}"

    def count(self, key, expected):
        value = re.search(re.escape(self.t[key]) + r"\s*(.+)", self.out)
        numbers = tuple(int(n) for n in re.findall(r"\d+", value[1])) if value else None
        assert numbers == expected, f"{key}: {numbers}, expected {expected}"

    def paths(self, *expected):
        """The files handed to the scanner, each exactly once."""
        got = self.d / "paths"
        got = sorted(got.read_text().splitlines()) if got.exists() else []
        want = sorted(str(self.d / name) for name in expected)
        assert got == want, f"scanned {got}, expected {want}"

    def calls(self):
        path = self.d / "calls"
        return path.read_text() if path.exists() else ""

    def logs(self, pattern="clamav_scan_*.log"):
        return sorted(self.home.glob(pattern))


# --- normal operation ---------------------------------------------------------

def test_clean_serial(b):
    b.add("a", "sub/b", "ERROR report.txt")
    b.run()
    b.has("clean")
    b.count("scanned", (3, 3))
    b.count("errors", (0,))
    b.paths("files/a", "files/sub/b", "files/ERROR report.txt")


def test_clean_parallel_every_file_once(b):
    names = [f"f{i:02}" for i in range(11)]
    b.add(*names)
    b.config["CHUNK_SIZE"] = "3"
    b.run(parallel=True)
    b.has("clean")
    b.paths(*(f"files/{n}" for n in names))
    assert b.calls().count("--file-list") == 4


def test_empty_directory(b):
    b.run()
    b.has("nothing")
    b.lacks("list_failed")


# --- C01: errors while collecting -----------------------------------------------

FIND = """/usr/bin/find "$@"
%s
exit 1"""


def test_c01_partial_list(b):
    b.add("a", "b")
    b.mock("find", FIND % """for f; do [[ $f == */files && $f == "$TMPDIR"/* ]] && sed -i '2,$d' "$f"; done
echo "find: '/x': Input/output error" >&2""")
    b.run()
    b.has("incomplete")
    b.lacks("clean")
    assert "Input/output error" in b.logs()[0].read_text()


def test_c01_empty_list_after_error(b):
    b.mock("find", "echo \"find: '/x': Input/output error\" >&2\nexit 1")
    b.run()
    b.has("list_failed")
    b.lacks("clean", "nothing")


def test_c01_silent_failure(b):
    b.add("a")
    b.mock("find", FIND % "exit 137")
    b.run()
    b.has("incomplete")
    assert "137" in b.out


def test_c01_list_cut_off_in_the_middle_of_a_path(b):
    # ".../files/dir" is all that is left of ".../files/directory/x"
    b.add("a", "dir/keep")
    b.mock("find", """for f; do [[ $f == */files && $f == "$TMPDIR"/* ]] && printf '%s' "$D/files/dir" > "$f"; done
echo "find: '/x': No space left on device" >&2
exit 1""")
    b.run()
    b.lacks("clean", "nothing")
    assert not b.calls(), "a truncated path was handed to the scanner"


def test_c01_vanished_directory_is_harmless(b):
    b.add("a")
    b.mock("find", FIND % "echo \"find: '/x/y': No such file or directory\" >&2")
    b.run()
    b.has("clean")


def test_c01_unreadable_is_not_clean(b):
    b.add("a", "secret", "locked/x")
    (b.files / "secret").chmod(0)
    (b.files / "locked").chmod(0)
    b.run()
    (b.files / "locked").chmod(0o700)
    b.has("incomplete")
    b.lacks("clean")
    b.paths("files/a")


# --- C02: splitting into chunks -------------------------------------------------

def test_c02_split_fails(b):
    b.add("a", "b")
    b.mock("split", 'head -n 1 "${@: -2:1}" > "${@: -1}aaaa"\nexit 1')
    b.run(parallel=True)
    b.lacks("clean")
    assert not b.calls(), "scanner started with an incomplete set of chunks"


# --- C03: status of the workers --------------------------------------------------

def test_c03_missing_status_of_one_chunk(b):
    b.add("a", "c")
    b.add("b", content="MARKER")
    b.config["CHUNK_SIZE"] = "1"
    b.mock("clamdscan", SCANNER.replace('cat "$list"', '[[ $list == *aaac ]] && mkdir "$list.rc"\ncat "$list"'))
    b.run(parallel=True)
    b.has("found", "lost")
    b.lacks("clean")
    assert "Test.Marker FOUND" in b.out


def test_c03_scanner_reports_too_little(b):
    b.add("a", "b")
    b.mock("clamscan", 'echo "$D/files/a: OK"\nexit 0')
    b.run()
    b.has("incomplete")
    b.count("scanned", (1, 2))


def test_c03_scanner_does_not_start(b):
    b.add("a")
    b.mock("clamscan", 'echo "ERROR: Malformed database"\nexit 2')
    b.run()
    b.has("failed")
    assert "Malformed database" in b.out


# --- C04: freshclam service ------------------------------------------------------

def freshclam(b, start, active="exit 0"):
    b.add("a")
    b.mock("sudo", 'case $1 in systemctl|freshclam) exec "$@";; *) exit 1;; esac')
    b.mock("freshclam", "exit 0")
    b.mock("systemctl", f"""case $1 in
is-active) {active} ;;
start) echo start >> "$D/units"; {start} ;;
*) exit 0 ;;
esac""")
    b.run(update="y")
    units = b.d / "units"
    return units.read_text().count("start") if units.exists() else 0


def test_c04_restart_fails(b):
    assert freshclam(b, 'echo "unit is masked" >&2; exit 1') == 2
    b.has("stays_off")
    assert "unit is masked" in b.out


def test_c04_second_attempt_works(b):
    assert freshclam(b, '[[ $(wc -l < "$D/units") -ge 2 ]]') == 2
    b.has("back")
    b.lacks("stays_off")


def test_c04_restart_works_at_once(b):
    assert freshclam(b, "exit 0") == 1
    b.lacks("back", "stays_off")


def test_c04_inactive_service_is_left_alone(b):
    assert freshclam(b, "exit 0", active="exit 3") == 0


# --- C05: quarantine ---------------------------------------------------------------

def test_c05_quarantine_is_a_file(b):
    b.add("a")
    target = b.home / "clamav_quarantine"
    target.write_text("mine")
    target.chmod(0o644)
    b.run(action="2")
    b.has("report_only", "clean")
    assert "--move" not in b.calls()
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_c05_quarantine_not_writable(b):
    b.add("a")
    # a symlink, so that the script does not simply fix the permissions
    (b.d / "readonly").mkdir(mode=0o500)
    (b.home / "clamav_quarantine").symlink_to(b.d / "readonly")
    b.run(action="2")
    b.has("report_only")
    assert "--move" not in b.calls()
    assert stat.S_IMODE((b.d / "readonly").stat().st_mode) == 0o500


def test_c05_quarantine_works(b):
    b.add("a")
    b.add("bad", content="MARKER")
    b.run(action="2")
    b.has("found")
    b.count("scanned", (2, 2))
    target = b.home / "clamav_quarantine"
    assert [p.name for p in target.iterdir()] == ["bad"]
    assert stat.S_IMODE(target.stat().st_mode) == 0o700


def test_c05_every_failed_move_is_shown(b):
    names = ["a", "b", "c", "d", "e"]
    b.add(*names, content="MARKER")
    b.mock("mv", """echo "ERROR: Can't unlink '$1' after copy: Permission denied"; exit 1""")
    b.run(action="2")
    b.has("found")
    b.count("scanned", (5, 5))
    for name in names:
        assert f"Can't unlink '{b.files / name}'" in b.out


# --- C06: log files -------------------------------------------------------------------

def test_c06_two_scans_in_one_second(b):
    b.add("a", "b")
    b.mock("date", "echo 20010101_123456")
    b.run(b.dialog("files/a"), b.dialog("files/b"))
    logs = [p.read_text() for p in b.logs()]
    assert len(logs) == 2
    assert all(any(str(b.files / n) in log for log in logs) for n in "ab")


# --- C07: list of an aborted chunk --------------------------------------------------------

def test_c07_list_cannot_be_saved(b):
    b.add("a")
    b.mock("cp", "exit 1")
    b.mock("clamdscan", "[[ $1 == --ping ]] && exit 0\nexit 124")
    b.run(parallel=True)
    b.has("not_saved")
    b.lacks("saved", "clean")
    assert not b.logs("*.list")


def test_c07_stalled_chunk(b):
    b.add("a", "b", "c")
    b.config["STALL_TIMEOUT"] = "2"
    b.mock("clamdscan", """[[ $1 == --ping ]] && exit 0
for a; do [[ $a == --file-list=* ]] && list=${a#*=}; done
head -n 1 "$list" | sed 's/$/: OK/'
exec sleep 30""")
    b.run(parallel=True)
    b.has("saved")
    b.lacks("clean", "not_saved")
    saved = Path(re.search(re.escape(b.t["saved"]) + r"(\S+)", b.out)[1])
    listed = saved.read_text().splitlines()
    assert sorted(listed) == [str(b.files / n) for n in "abc"]
    assert b.t["stopped"] + listed[1] in b.out


# --- C08: exclusions are literal --------------------------------------------------------------

def test_c08_special_characters(b):
    pairs = {"Music[1]": "Music1", "a*c": "abc", "d?f": "def", "g\\h": "gh"}
    for excluded, other in pairs.items():
        b.add(f"{excluded}/x", f"{other}/x")
    b.config["EXCLUDE_PATHS"] = "( " + " ".join(f"'{b.files}/{n}'" for n in pairs) + " )"
    b.run()
    b.paths(*(f"files/{n}/x" for n in pairs.values()))


def test_c08_exclusion_through_symlink(b):
    b.add("real/x", "a")
    (b.d / "alias").symlink_to(b.files / "real")
    b.config["EXCLUDE_PATHS"] = f"( '{b.d}/alias/' )"
    b.run()
    b.paths("files/a")


# --- C09: the path that was entered ----------------------------------------------------------------

def test_c09_symlink_and_dotdot(b):
    (b.d / "other/part").mkdir(parents=True)
    (b.d / "link").symlink_to(b.d / "other/part")
    (b.d / "other/target").write_text("x")
    (b.d / "target").write_text("x")
    b.run(path="link/../target")
    b.paths("other/target")


def test_c09_symlink_as_start(b):
    b.add("a")
    (b.d / "link").symlink_to(b.files)
    b.run(path="link")
    b.paths("files/a")


def test_c09_relative_and_quoted(b):
    b.add("My Files/a")
    b.run(path="'./files/../files/My Files/'")
    b.paths("files/My Files/a")


# --- C10: counting --------------------------------------------------------------------------------------

def test_c10_general_error_is_not_a_file(b):
    b.add("a")
    b.mock("clamscan", 'echo "ERROR: something general"\necho "$D/files/a: OK"\nexit 2')
    b.run()
    b.count("scanned", (1, 1))
    b.has("incomplete")
    assert "ERROR: something general" in b.logs()[0].read_text()


def test_c10_loading_bar_stays_out_of_the_log(b):
    b.add("a")
    b.mock("clamscan", """printf '\\e[?7lLoading: 1/3 sigs\\e[?7h\\r\\n\\e[?7h\\n'
echo "$D/files/a: OK\"""")
    b.run()
    b.has("clean")
    assert "Loading" not in b.logs()[0].read_text()


def test_c10_inaccessible_file_counts_once(b):
    # "a" still exists, so it has not vanished
    b.add("a", "b")
    b.mock("clamscan", """echo "$D/files/a: No such file or directory"
echo "WARNING: $D/files/a: Can't access file"
echo "$D/files/b: OK"
exit 2""")
    b.run()
    b.count("scanned", (1, 2))
    b.count("errors", (1,))


def test_c10_clamdscan_errors(b):
    b.add("a", "b", "c")
    b.mock("clamdscan", """[[ $1 == --ping ]] && exit 0
echo "ERROR: Can't access file $D/files/a"
echo "$D/files/b: Failed to open file"
echo "$D/files/c: OK"
exit 2""")
    b.run(parallel=True)
    b.count("scanned", (1, 3))
    b.count("errors", (2,))
    b.has("incomplete")


def test_c10_misleading_file_names(b):
    b.add("SCAN SUMMARY.exe", "x: moved to 'y'", content="MARKER")
    b.add("Time: 1", "a: OK", "z FOUND")
    for parallel in (False, True):
        b.run(parallel=parallel)
        b.count("hits", (2,))
        b.count("scanned", (5, 5))


def test_line_break_in_file_name(b):
    b.add("a", "new\nline")
    b.run()
    b.has("incomplete", "newline")
    b.paths("files/a")


# --- C11: pseudo filesystems -------------------------------------------------------------------------------

def test_c11_start_below_pseudo_path(b):
    b.add("sub/a")
    (b.d / "link").symlink_to(b.files / "sub")
    b.config["PSEUDO_PATHS"] = f"( '{b.files}' )"
    for path in ("files/sub", "files", "link"):
        # The scan is refused right after the path was entered.
        b.run(f"3\n{path}\n")
        b.has("pseudo")
    b.paths()


def test_c11_explicit_choice_of_an_excluded_path(b):
    b.add("sub/a")
    b.config["EXCLUDE_PATHS"] = f"( '{b.files}' )"
    b.run(path="files/sub")
    b.paths("files/sub/a")


def test_c11_removable_media(b):
    b.add("run/media/demo/stick/a", "run/user/b", "c")
    b.config["PSEUDO_PATHS"] = f"( '{b.files}/run' )"
    b.config["REMOVABLE_PATHS"] = f"( '{b.files}/run/media' )"
    b.run(path="files/run/media/demo/stick")
    b.paths("files/run/media/demo/stick/a")
    (b.d / "paths").unlink()
    b.run()
    b.paths("files/c")
    (b.d / "paths").unlink()
    b.run(mounts="y")
    b.paths("files/c", "files/run/media/demo/stick/a")


# --- files that vanish during the scan -----------------------------------------------------------------------

CLAMD = "[[ $1 == --ping ]] && exit 0\nfor a; do [[ $a == --file-list=* ]] && list=${a#*=}; done\n"
# Deletes every file called "gone*" and reports it in the way clamdscan does
VANISH = CLAMD + """rc=0
while IFS= read -r p; do
    case ${p##*/} in
        gone*) rm -f "$p"; echo "ERROR: Can't access file $p"; rc=2 ;;
        bad*)  echo "$p: Test.Marker FOUND"; [[ $rc == 0 ]] && rc=1 ;;
        *)     echo "$p: OK" ;;
    esac
done < "$list"
exit $rc"""


def test_gone_is_not_a_gap(b):
    b.add("a", "gone1", "gone 2", "sub/gone3")
    b.mock("clamdscan", VANISH)
    b.run(parallel=True)
    b.has("clean")
    b.lacks("incomplete", "code")
    b.count("scanned", (1, 4))
    b.count("errors", (0,))
    assert re.search(re.escape(b.t["vanished"]) + r"\s+3 ", b.out)
    log = b.logs()[0].read_text()
    assert "gone 2" in log and "Can't access" not in log


def test_gone_serial(b):
    b.add("a", "b")
    b.mock("clamscan", """rm "$D/files/a"
echo "$D/files/a: No such file or directory"
echo "WARNING: $D/files/a: Can't access file"
echo "$D/files/b: OK"
exit 2""")
    b.run()
    b.has("clean")
    b.count("scanned", (1, 2))
    log = b.logs()[0].read_text()
    assert log.count("files/a") == 1, log


def test_gone_does_not_hide_other_problems(b):
    b.add("a", "gone")
    b.mock("clamdscan", VANISH.replace("*)     echo", '*) [[ ${p##*/} == a ]] && echo "ERROR: strange"; echo'))
    b.run(parallel=True)
    b.has("incomplete")
    b.mock("clamdscan", VANISH.replace("exit $rc", "exit 139"))
    b.add("gone")
    b.run(parallel=True)
    b.has("incomplete", "code")


def test_gone_explains_only_its_own_chunk(b):
    b.add("a", "gone")
    b.config["CHUNK_SIZE"] = "1"
    b.mock("clamdscan", VANISH.replace("exit $rc", "exit 2"))
    b.run(parallel=True)
    b.has("incomplete", "code")


def test_gone_and_found(b):
    b.add("gone", "bad", "a")
    b.mock("clamdscan", VANISH)
    b.run(parallel=True)
    b.has("found")
    b.count("scanned", (2, 3))
    assert b.t["incomplete"].split()[-1] not in b.out


def test_gone_all_files(b):
    b.add("gone1", "gone2")
    b.mock("clamdscan", VANISH)
    b.run(parallel=True)
    b.has("failed")
    b.lacks("clean")


def test_gone_only_for_known_messages(b):
    # Cutting at the last ": " yields a path here that never existed.
    b.add("a", "b")
    b.mock("clamdscan", CLAMD + """echo "$D/files/a: OK"
echo "$D/files/b: lstat() failed: Permission denied. ERROR"
exit 2""")
    b.run(parallel=True)
    b.has("incomplete")
    b.count("errors", (1,))


def test_gone_directory_locked_meanwhile(b):
    # The file is still there, we just cannot see it any more.
    b.add("a", "sub/x")
    b.mock("clamdscan", CLAMD + """chmod 000 "$D/files/sub"
echo "$D/files/a: OK"
echo "ERROR: Can't access file $D/files/sub/x"
exit 2""")
    b.run(parallel=True)
    b.has("incomplete")
    b.count("errors", (1,))


def test_gone_filesystem_unmounted(b):
    # A USB drive that is unplugged takes all its files with it.
    b.add("a", "my stick/gone1", "my stick/sub/gone2", "stick/gone3")
    (b.d / "mounts").write_text(f"25 1 8:1 / / rw\n26 1 8:2 / {b.files}/my\\040stick rw\n27 1 8:3 / /other rw\n")
    b.mock("awk", """[[ ${@: -1} == /proc/self/mountinfo ]] || exec /usr/bin/awk "$@"
/usr/bin/awk "${@:1:$#-1}" "$D/mounts" """)
    b.mock("clamdscan", VANISH.replace("rc=0\n", 'rc=0; sed -i "/8:[23]/d" "$D/mounts"\n', 1))
    b.run(parallel=True)
    b.has("incomplete", "unmounted")
    b.lacks("clean")
    b.count("unmounted", (2,))
    assert re.search(re.escape(b.t["vanished"]) + r"\s+1 ", b.out)


# --- files above the limit of clamd ------------------------------------------------------------------------------

MB = 1 << 20
FLAGS = "--stdout --alert-exceeds-max=yes --max-filesize=2000M --max-scansize=2000M"


def separate_scanners(b):
    """Lets each stand-in keep its own list of the files it was given."""
    for name in ("clamscan", "clamdscan"):
        b.mock(name, SCANNER.replace("$D/paths", f"$D/{name}.paths").replace("$D/calls", f"$D/{name}.calls"))


def files_of(b, scanner):
    path = b.d / f"{scanner}.paths"
    return sorted(Path(p).name for p in path.read_text().splitlines()) if path.exists() else []


def test_size_second_scan(b):
    separate_scanners(b)
    b.add("small")
    b.add_sized("exactly", 25 * MB)
    b.add_sized("above", 25 * MB + 1)
    b.add_sized("large", 300 * MB)
    b.run(parallel=True)
    b.has("clean", "limit")
    b.count("scanned", (4, 4))
    assert files_of(b, "clamdscan") == ["exactly", "small"]
    assert files_of(b, "clamscan") == ["above", "large"]
    assert FLAGS in (b.d / "clamscan.calls").read_text()


def test_size_declined(b):
    separate_scanners(b)
    b.add("small")
    b.add_sized("large", 26 * MB)
    b.run(parallel=True, big="n")
    b.has("incomplete", "above")
    b.lacks("clean")
    b.count("scanned", (1, 2))
    assert files_of(b, "clamdscan") == ["small"] and not files_of(b, "clamscan")
    assert str(b.files / "large") in b.logs()[0].read_text()


def test_size_only_large_files(b):
    separate_scanners(b)
    b.add_sized("large", 26 * MB)
    b.run(parallel=True)
    b.has("clean")
    assert files_of(b, "clamscan") == ["large"] and not files_of(b, "clamdscan")
    b.run(parallel=True, big="n")
    b.has("failed")
    b.lacks("clean", "nothing")


def test_size_second_scan_only_reports(b):
    b.add("bad", content="MARKER")
    b.add_sized("large", 26 * MB, content="MARKER")
    b.run(parallel=True, action="2")
    b.has("found")
    b.count("hits", (2,))
    b.count("not_moved", (1,))
    assert (b.files / "large").exists() and not (b.files / "bad").exists()


def test_size_second_scan_fails(b):
    b.add("a")
    b.add_sized("large", 26 * MB)
    b.mock("clamscan", 'echo "ERROR: Malformed database"\nexit 2')
    b.run(parallel=True)
    b.has("incomplete", "code")
    b.count("scanned", (1, 2))


def test_size_too_large_for_clamav(b):
    b.add("a")
    b.add_sized("large", 2000 * MB)
    b.add_sized("huge", 2000 * MB + 1)
    b.mock("clamscan", 'for a; do [[ $a == --file-list=* ]] && list=${a#*=}; done\ncat "$list" >> "$D/paths"\nsed "s/$/: OK/" "$list"')
    b.run()
    b.has("incomplete", "huge")
    b.paths("files/a", "files/large")
    assert str(b.files / "huge") in b.logs()[0].read_text()


def test_size_which_limit_counts(b):
    b.add("a")
    b.add_sized("large", 60 * MB)
    for conf, limit in {
        "MaxFileSize 100M\nMaxScanSize 40M\n": 40,
        "MaxFileSize 41943040\nMaxScanSize 0\n": 40,
        "#MaxFileSize 1M\n  MaxFileSize\t30m\nMaxScanSize 1G\n": 30,
        "MaxThreads 3\n": 25,
        "MaxFileSize 0\nMaxScanSize 0\n": None,
        "MaxFileSize 4000M\nMaxScanSize 2G\n": None,
    }.items():
        b.conf(conf)
        b.run(parallel=True, big="n" if limit else None)
        if limit:
            b.has("incomplete")
            assert f"{b.t['limit']} {limit} MB" in b.out, conf
        else:
            b.has("clean")
            b.lacks("limit")


def test_size_defaults_of_the_installed_version(b):
    # clamconf fills in what the file leaves open
    b.add("a")
    b.conf("MaxThreads 3\n")
    b.mock("clamconf", """[[ -f $2/clamd.conf ]] && printf 'Config file: clamd.conf\\nMaxScanSize = "419430400"\\nMaxFileSize = "104857600"\\n'""")
    b.run(parallel=True)
    assert f"{b.t['limit']} 100 MB" in b.out


def test_size_unknown(b):
    b.add("a")
    (b.d / "clamd.conf").unlink()
    b.run(parallel=True)
    b.has("assumed", "clean")


def test_size_configuration_changed_while_running(b):
    b.add("a")
    b.conf("MaxFileSize 2000M\nMaxScanSize 2000M\n")
    b.mock("pgrep", "echo 4711")
    b.mock("ps", "echo '   1000'")
    b.run(parallel=True)
    b.has("stale", "assumed")
    b.lacks("limit")
    past = (b.d / "clamd.conf").stat().st_mtime - 2000
    os.utime(b.d / "clamd.conf", (past, past))
    b.run(parallel=True, big=None)
    b.has("clean")
    b.lacks("stale", "limit")


# --- "Heuristics.Limits.Exceeded" is not a virus --------------------------------------------------------------------

def test_limit_exceeded_is_not_a_detection(b):
    b.add("a", "b.zip")
    b.mock("clamscan", """echo "$D/files/a: OK"
echo "$D/files/b.zip: Heuristics.Limits.Exceeded.MaxFiles FOUND"
exit 1""")
    b.run()
    b.has("incomplete", "limited")
    b.lacks("found", "code")
    b.count("hits", (0,))
    b.count("scanned", (1, 2))
    assert "(MaxFiles): " + str(b.files / "b.zip") in b.logs()[0].read_text()


def test_limit_in_a_file_name_does_not_hide_a_detection(b):
    b.add("x: Heuristics.Limits.Exceeded.MaxFiles FOUND", content="MARKER")
    b.run()
    b.has("found")
    b.count("hits", (1,))


def test_limit_alert_never_together_with_moving(b):
    b.add("a")
    b.run()
    assert "--alert-exceeds-max=yes" in b.calls()
    (b.d / "calls").unlink()
    b.run(action="2")
    assert "--move" in b.calls() and "--alert-exceeds-max" not in b.calls()
    (b.d / "calls").unlink()
    # The same setting in clamd.conf cannot be switched off from here.
    b.conf("MaxFileSize 25M\nMaxScanSize 100M\nAlertExceedsMax yes\n")
    b.run(parallel=True, action="2")
    b.has("clean")
    assert "AlertExceedsMax" in b.out and "--move" not in b.calls()


# --- runner ----------------------------------------------------------------------------------------------------

def execute(job):
    name, func, lang = job
    with tempfile.TemporaryDirectory() as tmp:
        box = Box(lang, tmp)
        try:
            func(box)
        except Exception as e:  # noqa: BLE001 - report every failure and go on
            out = "\n".join("    " + line for line in getattr(box, "out", "").splitlines())
            return f"FAIL {lang} {name}\n  {type(e).__name__}: {e}\n{out}"
        finally:
            for path in Path(tmp).rglob("*"):
                if path.is_dir() and not path.is_symlink():
                    path.chmod(0o700)
    return f"ok   {lang} {name}"


def main():
    if os.geteuid() == 0:
        sys.exit("Please run the tests as a normal user, not as root.")
    wanted = sys.argv[1:] or [""]
    tests = [(n, f) for n, f in globals().items() if n.startswith("test_") and any(w in n for w in wanted)]
    jobs = [(n, f, lang) for n, f in tests for lang in TEXT]
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as pool:
        results = list(pool.map(execute, jobs))
    print("\n".join(results))
    failed = sum(r.startswith("FAIL") for r in results)
    print(f"\n{len(results) - failed} passed, {failed} failed")
    sys.exit(1 if failed or not results else 0)


if __name__ == "__main__":
    main()
