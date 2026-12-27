# Changelog

🇩🇪 [Deutsch](#deutsch) · 🇬🇧 [English](#english)

---

<a id="deutsch"></a>

## Deutsch

### 1.3.2

**Große Dateien galten als geprüft, waren es aber nicht**

* `clamd` überspringt Dateien, die größer sind als `MaxFileSize` oder
  `MaxScanSize` (unter Debian und Ubuntu 25 MB), und meldet sie als „OK“. Das
  Skript liest das Limit jetzt aus, nennt es vor dem Scan und bietet an, diese
  Dateien am Ende mit `clamscan` zu prüfen. Der Nachscan meldet Funde nur. Ohne
  ihn ist das Ergebnis „unvollständig“, und die Dateien stehen im Protokoll.
* Wurde `clamd.conf` geändert, ohne `clamd` neu zu starten, weist das Skript
  darauf hin und verlässt sich nicht auf die neuen Werte.
* Im `clamscan`-Modus gilt jetzt eine Grenze von 2000 MB statt 1000 MB. Was
  darüber liegt, kann ClamAV nicht prüfen und zählt als Lücke.
* `Heuristics.Limits.Exceeded` gilt nicht mehr als Fund, sondern als „nicht
  vollständig geprüft“. Steht `AlertExceedsMax` in `clamd.conf`, wird nur
  gemeldet, damit solche Dateien nicht verschoben oder gelöscht werden.

**Gelöschte Dateien sind keine Lesefehler mehr**

* Dateien, die während des Scans verschwinden, werden getrennt gezählt und machen
  das Ergebnis nicht mehr „unvollständig“. Auf einem laufenden Server war
  „sauber“ sonst praktisch unerreichbar. Ausnahme: Wurde ihr Laufwerk abgezogen
  oder ausgehängt, bleibt der Scan „unvollständig“.
* „Geprüfte Dateien“ zählt nur noch, was wirklich geprüft wurde — bisher waren
  Lesefehler darin enthalten.
* Aktive Auslagerungsdateien werden ausgelassen.

### 1.3.1

**„Sauber“ heißt jetzt: Jede gefundene Datei wurde geprüft**

* Fehler vor, während und nach dem Scan fließen ins Ergebnis ein: abgebrochene
  Dateierfassung, Fehler beim Zerlegen in Pakete, Pakete ohne Status, Dateien
  ohne Ergebnis, nicht lesbare Dateien. Statt „sauber“ steht dann
  „unvollständig“ (oder „fehlgeschlagen“) samt Gründen da, auch im Protokoll.
* Eine Dateiliste, die sich nicht vollständig schreiben ließ, wird verworfen —
  ein abgeschnittener Pfad hätte ein ganzer Ordner sein können.

**Fehlerbehebungen**

* Bei Dateien mit „SCAN SUMMARY“ im Namen wurde der Fund verschluckt.
* Pfade wie `link/../ziel` führten auf das falsche Objekt. Gescannt wird jetzt
  immer der physisch aufgelöste Pfad.
* `EXCLUDE_PATHS`: `[`, `*`, `?` und `\` galten als Muster — `Musik[1]` schloss
  `Musik1` aus. Einträge gelten jetzt wörtlich, Symlinks darin werden aufgelöst.
* Ordner **innerhalb** von `/proc`, `/sys`, `/dev`, `/run` und `/snap` wurden bei
  direkter Auswahl doch gescannt. Ausnahme ist `REMOVABLE_PATHS` (`/run/media`).
* „Auch eingehängte Dateisysteme“ ließ USB-Laufwerke unter `/run/media` (Fedora,
  Arch, openSUSE) aus.
* Zähler: Verschobene, gelöschte und verschwundene Dateien zählten doppelt,
  allgemeine Fehlermeldungen als Datei („3 von 2“); `Failed to open file` zählte
  nicht als Lesefehler.
* Startet der freshclam-Dienst nach dem Update nicht wieder, wird das gemeldet
  und beim Beenden erneut versucht.
* Ist der Quarantäneordner unbrauchbar, wird vor dem Scan auf „nur melden“
  umgestellt; die Rechte fremder Dateien bleiben unverändert.
* Zwei Scans in derselben Sekunde überschrieben sich das Protokoll. Ist es nicht
  beschreibbar, wird das gemeldet.
* Die Liste eines abgebrochenen Pakets wird nur noch genannt, wenn sie wirklich
  gespeichert wurde.
* Dateien mit Zeilenumbruch im Namen werden gezählt und genannt, statt als zwei
  falsche Pfade in der Liste zu landen.

**Neu**

* Regressionstests für beide Sprachfassungen (`tests/run_tests.py`), auch in der
  CI.

### 1.3.0

**Neu**

* **Restzeit-Schätzung** im Fortschrittsbalken („41:07, noch ~14:12“), berechnet
  aus dem bisherigen Durchschnittstempo. Sie erscheint nach 10 s mit
  Ergebnissen; die Ladezeit der Signaturdatenbank zählt nicht mit.
* **Btrfs-Subvolumes** desselben Dateisystems (Fedora, openSUSE: `/home`, `/var`,
  `/opt` …) werden ohne Rückfrage mitgescannt und vor dem Scan aufgelistet.
  Verschachtelte Subvolumes und Snapshots bleiben draußen.
* **`SNAPSHOT_PATHS`** (Standard `/.snapshots`): Snapshot-Bäume werden auch beim
  Scan über Dateisystemgrenzen hinweg übersprungen.
* **`doas`** wird als Alternative zu `sudo` unterstützt (inkl. `DOAS_USER` für
  Protokoll und Quarantäne).
* **ShellCheck-CI** (GitHub Actions) bei jedem Push und Pull Request, inklusive
  Prüfung, dass beide Sprachfassungen dieselbe Version tragen.

**Geändert**

* Beginnt ein Scan innerhalb eines ausgeschlossenen Pfads (`EXCLUDE_PATHS`,
  `SNAPSHOT_PATHS`, Quarantäne), wird er trotzdem gescannt — die ausdrückliche
  Wahl hat Vorrang. Pseudo-Dateisysteme bleiben immer ausgeschlossen.

### 1.2.0

**Fehlerbehebungen**

* Fortschrittszeile war 82–87 Zeichen breit und brach in 80-Spalten-Terminals
  um; jedes Neuzeichnen hinterließ eine Kopie. Der Balken passt sich jetzt der
  Terminalbreite an.
* Relativer Scanpfad: `clamscan` gab relative Pfade aus, die nicht gezählt
  wurden („2 von 32 Dateien“). Ein Symlink als Startordner lieferte 0 Dateien.
* Dateien mit „ERROR“ oder „Can't open“ im Namen wurden als Lesefehler gezählt.
* Mehrere Scans pro Sitzung: Temporärdateien blieben liegen, ältere Protokolle
  blieben root-eigen, der Quarantäne-Hinweis wurde in spätere Scans übernommen.
* Serieller `clamscan`-Modus: Anzeige stand bei großen Dateien still; sie wird
  jetzt jede Sekunde aktualisiert.
* „Mit Fehlern beendet“ verdeckte gefundene Schadsoftware — Funde haben jetzt
  Vorrang.
* `clamd`-Start: falscher Dienstname unter Arch, „active“ wurde schon als bereit
  gewertet, `clamd` außerhalb von systemd wurde ignoriert; `freshclam`-Dienst
  unter openSUSE.
* Ohne root wurden nicht lesbare Dateien stillschweigend weggelassen; sie werden
  jetzt gezählt und gemeldet.

**Verbesserungen**

* Hänger-Erkennung über Markierungsdatei statt Exit-Code; `script` läuft immer
  mit Bash; fertige Pakete werden nicht mehr jede Sekunde neu geprüft.
* Quarantäne-Ordner wird immer übersprungen; Pfade per Drag & Drop (in
  Anführungszeichen) werden akzeptiert; Prüfung nach automatischer Installation.

### 1.1.0

Erste veröffentlichte Version.

---

<a id="english"></a>

## English

### 1.3.2

**Large files counted as checked, but were not**

* `clamd` skips files that are larger than `MaxFileSize` or `MaxScanSize` (25 MB
  on Debian and Ubuntu) and reports them as "OK". The script now reads this
  limit, names it before the scan and offers to check these files with
  `clamscan` at the end. This second scan merely reports detections. Without it
  the result is "incomplete", and the files are listed in the log.
* If `clamd.conf` was changed without restarting `clamd`, the script says so and
  does not rely on the new values.
* In `clamscan` mode the limit is now 2000 MB instead of 1000 MB. ClamAV cannot
  check anything above that, so it counts as a gap.
* `Heuristics.Limits.Exceeded` no longer counts as a detection but as "not
  checked completely". If `AlertExceedsMax` is set in `clamd.conf`, detections
  are only reported, so that such files are not moved or deleted.

**Deleted files are no longer read errors**

* Files that vanish during the scan are counted separately and no longer make the
  result "incomplete". On a live server "clean" was practically out of reach
  otherwise. The exception: if their drive was unplugged or unmounted, the scan
  remains "incomplete".
* "Files scanned" only counts what was really checked — so far it included read
  errors.
* Active swap files are left out.

### 1.3.1

**"Clean" now means: every file found was checked**

* Errors before, during and after the scan are part of the result: aborted file
  collection, errors while splitting into chunks, chunks without a status, files
  without a result, unreadable files. Instead of "clean" the result is then
  "incomplete" (or "failed") with the reasons, in the log as well.
* A file list that could not be written completely is discarded — a truncated
  path could have been an entire directory.

**Bug fixes**

* The detection was swallowed for files with "SCAN SUMMARY" in their name.
* Paths such as `link/../target` led to the wrong object. The scan now always
  uses the physically resolved path.
* `EXCLUDE_PATHS`: `[`, `*`, `?` and `\` were treated as a pattern — `Music[1]`
  excluded `Music1`. Entries are now literal, symlinks in them are resolved.
* Directories **inside** `/proc`, `/sys`, `/dev`, `/run` and `/snap` were scanned
  after all when chosen directly. The exception is `REMOVABLE_PATHS`
  (`/run/media`).
* "Also scan mounted filesystems" left out USB drives below `/run/media`
  (Fedora, Arch, openSUSE).
* Counters: moved, deleted and vanished files counted twice, general error
  messages counted as a file ("3 of 2"); `Failed to open file` did not count as
  a read error.
* If the freshclam service does not start again after the update, this is
  reported and retried on exit.
* If the quarantine folder is unusable, the scan switches to "report only"
  beforehand; permissions of unrelated files are left alone.
* Two scans in the same second overwrote each other's log. If the log cannot be
  written, this is reported.
* The list of an aborted chunk is only mentioned if it was really saved.
* Files with a line break in their name are counted and reported instead of
  ending up in the list as two wrong paths.

**New**

* Regression tests for both language versions (`tests/run_tests.py`), also run
  in CI.

### 1.3.0

**New**

* **Remaining-time estimate** in the progress bar ("41:07, ~14:12 left"),
  computed from the average speed so far. It appears after 10 s of results; the
  time spent loading the signature database does not count.
* **Btrfs subvolumes** of the same filesystem (Fedora, openSUSE: `/home`, `/var`,
  `/opt` …) are scanned without asking and listed before the scan. Nested
  subvolumes and snapshots stay out.
* **`SNAPSHOT_PATHS`** (default `/.snapshots`): snapshot trees are skipped even
  when scanning across filesystems.
* **`doas`** is supported as an alternative to `sudo` (including `DOAS_USER` for
  log and quarantine).
* **ShellCheck CI** (GitHub Actions) on every push and pull request, including a
  check that both language versions carry the same version number.

**Changed**

* A scan that starts inside an excluded path (`EXCLUDE_PATHS`,
  `SNAPSHOT_PATHS`, quarantine) still scans it — the explicit choice wins.
  Pseudo filesystems always stay excluded.

### 1.2.0

**Bug fixes**

* The progress line was 82–87 columns wide and wrapped in 80-column terminals;
  every redraw left a copy behind. The bar now adapts to the terminal width.
* Relative scan path: `clamscan` printed relative paths that were never counted
  ("2 of 32 files"). A symlink as start directory yielded 0 files.
* Files with "ERROR" or "Can't open" in their name were counted as read errors.
* Several scans per session: temp files piled up, earlier logs stayed owned by
  root, the quarantine note carried over into later scans.
* Serial `clamscan` mode: the display froze on large files; it now updates
  every second.
* "Finished with errors" hid detected malware — detections now take priority.
* `clamd` start: wrong service name on Arch, "active" was taken as ready, a
  `clamd` outside systemd was ignored; `freshclam` service on openSUSE.
* Without root, unreadable files were silently dropped; they are now counted
  and reported.

**Improvements**

* Stall detection via marker file instead of exit code; `script` always runs
  the command with bash; finished chunks are no longer polled every second.
* The quarantine folder is always skipped; drag & drop paths (in quotes) are
  accepted; ClamAV is re-checked after an automatic installation.

### 1.1.0

First published version.
