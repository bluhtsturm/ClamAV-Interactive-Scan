# ClamAV Interactive Scan

[![ShellCheck](https://github.com/bluhtsturm/ClamAV-Interactive-Scan/actions/workflows/shellcheck.yml/badge.svg)](https://github.com/bluhtsturm/ClamAV-Interactive-Scan/actions/workflows/shellcheck.yml)

Ein interaktives Bash-Frontend für ClamAV mit Live-Fortschrittsbalken, parallelem
`clamdscan` und Hänger-Erkennung.

*An interactive Bash front-end for ClamAV with a live progress bar, parallel
`clamdscan` and stall detection.*

🇩🇪 [Deutsche Dokumentation](#deutsch) · 🇬🇧 [English documentation](#english)

| Datei / File      | Sprache / Language          |
| ----------------- | --------------------------- |
| `antivirus_de.sh`    | Deutsche Oberfläche         |
| `antivirus_en.sh` | English user interface      |

Beide Dateien sind funktional identisch — nur Texte und Kommentare unterscheiden sich.

*Both files are functionally identical — only texts and comments differ.*

Änderungen je Version / changes per version: [CHANGELOG.md](CHANGELOG.md)

---

<a id="deutsch"></a>

## Deutsch

### Warum dieses Skript?

`clamscan` auf ein komplettes System loszulassen ist unangenehm: Es gibt keinen
Fortschritt, keine Zeitschätzung, es läuft in `/proc/kcore` hinein und bleibt bei
einzelnen Dateien gerne minutenlang oder dauerhaft hängen. `clamdscan` ist deutlich
schneller, kann aber weder Verzeichnisse ausschließen noch parallel arbeiten.

Dieses Skript legt eine Bedienoberfläche darüber:

* **Live-Fortschrittsbalken** mit Prozent, Dateizähler, Trefferzahl, Laufzeit und
  geschätzter Restzeit — gespeist aus der laufenden ClamAV-Ausgabe, ohne zweiten
  Verzeichnisdurchlauf. Der Balken passt sich der Breite des Terminals an.
* **Paralleler `clamdscan`-Modus**: Die Dateiliste wird in Pakete zerlegt, die von
  mehreren unabhängigen `clamdscan`-Prozessen gleichzeitig abgearbeitet werden.
* **Hänger-Erkennung**: Ein Paket, das seit `STALL_TIMEOUT` Sekunden keine einzige
  neue Ergebniszeile schreibt, wird gezielt beendet — und das Skript sagt genau,
  **bei welcher Datei** es stehengeblieben ist.
* **Explizite Dateiliste** statt rohem Pfad: Pseudo-Dateisysteme (`/proc`, `/sys`,
  `/dev`, `/run`, `/snap`), Snapshots und eigene Ausschlüsse werden sicher
  übersprungen; nicht lesbare Dateien werden gezählt statt verschwiegen.
* **Ehrliches Ergebnis**: „sauber“ gibt es nur, wenn jede gefundene Datei auch
  geprüft wurde. Sonst heißt es „unvollständig“, mit den Gründen dazu.
* **Auch große Dateien**: `clamd` überspringt Dateien über seinem Größenlimit
  (oft 25 MB) und meldet sie trotzdem als „OK“. Das Skript erkennt das und prüft
  sie auf Wunsch am Ende mit `clamscan`.
* **Btrfs-tauglich**: Subvolumes desselben Dateisystems (z. B. `/home`, `/var`
  unter Fedora und openSUSE) werden automatisch mitgescannt.
* **Automatische Vorbereitung**: Signatur-Update, Start von `clamd` (Dienstnamen
  von Debian, Fedora, Arch und openSUSE), Erkennung der Distribution und
  optionale Installation von ClamAV — über `sudo` oder `doas`.
* **Sauberer Abbruch**: Strg+C beendet die komplette Prozesshierarchie und räumt
  temporäre Dateien auf.

### Beispielausgabe

```
====================================
   ClamAV — interaktiver Scan v1.3.2
====================================
1) Internes System scannen (/)
2) Externes Laufwerk scannen
3) Beliebiges Verzeichnis scannen
4) Beenden
Auswahl: 1

Virensignaturen aktualisieren? [J/n]: j
...
Erfasse Dateien (kann bei großen Volumes dauern) ...
Zu scannen: 612483 Dateien

Scan läuft — Abbruch mit Strg+C.
/home/user/Downloads/test.exe: Win.Test.EICAR_HDB-1 FOUND
[#################------]  74% (453901/612483) — 1 Fund(e) — 41:07, noch ~14:12
```

### Voraussetzungen

| Komponente         | Anmerkung                                                     |
| ------------------ | ------------------------------------------------------------- |
| **Bash ≥ 4.4**     | wegen assoziativer Arrays, `wait -n` und `mapfile -d`          |
| **ClamAV**         | `clamscan` und/oder `clamdscan` (+ `clamav-daemon` empfohlen)  |
| **coreutils**      | `split`, `timeout`, `stdbuf`, `nproc`, `realpath`, `stat`, `stty`, `wc` |
| **findutils**      | GNU `find` (`-readable`, `-xdev`, `-fprint`)                   |
| **procps**         | `pkill` — ohne das Paket funktioniert der Abbruch weniger sauber |
| **util-linux**     | `script` (optional, erzwingt zeilenweise Ausgabe von ClamAV), `findmnt` (optional, für Btrfs-Subvolumes) |
| **systemd**        | optional, für Start/Stopp von `clamd` und `freshclam`          |
| **sudo** / **doas**| optional; als root läuft das Skript auch ohne                  |

Getestet unter Debian/Ubuntu; Fedora, Arch und openSUSE werden bei der Installation
und beim Dienststart mit berücksichtigt.

### Installation

```bash
git clone https://github.com/bluhtsturm/clamav-interactive-scan.git
cd clamav-interactive-scan
chmod +x antivirus_de.sh antivirus_en.sh
```

ClamAV selbst kann das Skript beim ersten Start installieren; manuell etwa so:

```bash
sudo apt install clamav clamav-daemon      # Debian/Ubuntu
sudo dnf install clamav clamav-update clamd # Fedora
sudo pacman -S clamav                       # Arch
sudo zypper install clamav                  # openSUSE
```

Optional systemweit verfügbar machen:

```bash
sudo install -m 755 antivirus_de.sh /usr/local/bin/antivirus
```

### Benutzung

```bash
./antivirus_de.sh          # Benutzerkontext: liest nur, was der eigene Account darf
sudo ./antivirus_de.sh     # empfohlen für den Systemscan (/), alternativ doas
```

Das Skript führt durch folgende Fragen:

1. **Was soll gescannt werden?** System (`/`), externes Laufwerk (aus
   `/media/$USER` bzw. `/run/media/$USER`) oder ein beliebiger Pfad.
2. **Signaturen aktualisieren?** Stoppt bei Bedarf den freshclam-Dienst
   (`clamav-freshclam` bzw. `freshclam`), ruft `freshclam` auf und startet den
   Dienst danach wieder. Klappt das nicht, wird es gemeldet und beim Beenden
   erneut versucht.
3. **Umgang mit Funden:** nur melden (Standard), in Quarantäne verschieben oder
   löschen. Löschen muss durch Eintippen von `LOESCHEN` (englische Fassung:
   `DELETE`) bestätigt werden. Ist der Quarantäneordner nicht benutzbar, wird
   nur gemeldet.
4. **`clamdscan` verwenden?** Startet `clamd` bei Bedarf und wartet, bis der
   Daemon antwortet. Schlägt das fehl, wird automatisch auf `clamscan`
   zurückgefallen.
5. **Parallele Verbindungen** (nur `clamdscan`): Vorgabe ist `nproc`.
6. **Größere Dateien am Ende mit `clamscan` prüfen?** Nur bei `clamdscan`, und
   nur, wenn dessen Limit unter 2000 MB liegt. Dieser Nachscan meldet Funde nur,
   er verschiebt und löscht nichts, und braucht zusätzlich gut 1 GB RAM. Ohne ihn
   zählen diese Dateien als Lücke.
7. **Auch eingehängte Dateisysteme?** Ohne diese Option bleibt der Scan per
   `-xdev` auf dem Dateisystem des Startpfads — eine separate `/home`-Partition
   oder ein USB-Stick wird dann **nicht** mitgescannt. Eingehängte Btrfs-Subvolumes
   **desselben** Dateisystems (Standard bei Fedora und openSUSE: `/home`, `/var`,
   `/opt` …) werden dagegen automatisch mitgenommen und vor dem Scan aufgelistet;
   Snapshots bleiben draußen.

Abbruch jederzeit mit **Strg+C**: Worker werden beendet, Temporärdateien gelöscht,
das bisherige Protokoll bleibt erhalten.

### Wie der parallele Scan funktioniert

```
   find -> Dateiliste
              |
        split -l CHUNK_SIZE
              |
   part_aaaa  part_aaab  part_aaac ...      (Pakete)
        |          |          |
   clamdscan  clamdscan  clamdscan          (max. THREADS gleichzeitig)
        |          |          |
   part_*.out  part_*.out  part_*.out       (je eigene Ausgabedatei)
              |
        Monitor-Schleife (1 s Takt)
        - liest neue Zeilen nach
        - zeichnet den Fortschrittsbalken
        - erkennt Pakete ohne Fortschritt
```

Wichtige Entscheidungen dahinter:

* **Kein `clamdscan -m` (Multiscan).** Multiscan öffnet innerhalb *einer*
  Verbindung sehr viele Dateideskriptoren gleichzeitig und ist die
  wahrscheinlichste Ursache für Hänger. Stattdessen laufen mehrere unabhängige
  Prozesse — genau das Modell, für das `clamd` mit `MaxThreads` ausgelegt ist.
* **Jeder Worker schreibt in eine eigene Datei.** Auf gemeinsamem stdout können
  sich Zeilen mehrerer Prozesse mitten in der Zeile vermischen.
* **Fortschritt statt Gesamtdauer als Kriterium.** Ein langsamer Rechner darf
  beliebig lange brauchen, solange überhaupt etwas passiert. Nur echter
  Stillstand wird abgebrochen.
* **Nur vollständige Zeilen werden ausgewertet.** `wc -l` zählt ausschließlich
  zeilenendenterminierte Zeilen; eine gerade erst begonnene Zeile wird
  automatisch bis zum nächsten Durchlauf zurückgestellt.

### Konfiguration

Am Kopf des Skripts:

| Variable          | Standard | Bedeutung                                                          |
| ----------------- | -------- | ------------------------------------------------------------------ |
| `CHUNK_SIZE`      | `2000`   | Dateien pro Paket. Kleiner = feinerer Fortschritt, mehr Prozessstarts |
| `STALL_TIMEOUT`   | `900`    | Sekunden ohne neue Ergebniszeile, ab denen ein Paket als hängend gilt |
| `BATCH_TIMEOUT`   | `28800`  | absolute Obergrenze pro Paket (Notnagel, sollte nie greifen)        |
| `EXCLUDE_PATHS`   | leer     | zusätzliche Pfade, die übersprungen werden*                         |
| `SNAPSHOT_PATHS`  | `/.snapshots` | Snapshot-Bäume (snapper), werden übersprungen*                 |
| `PSEUDO_PATHS`    | `/proc /sys /dev /run /snap` | Pseudo-Dateisysteme, nie scannen                |
| `REMOVABLE_PATHS` | `/run/media` | Ausnahme davon: hier hängen USB-Laufwerke                       |
| `CLAMD_CONFS`     | siehe Skript | mögliche Orte der `clamd.conf`; die erste lesbare zählt         |
| `MAX_FILE_MB`     | `2000`   | größte Datei für `clamscan`. Mehr kann ClamAV nicht (Grenze knapp unter 2 GiB) |

\* Beginnt ein Scan **innerhalb** eines solchen Pfads (oder in der Quarantäne),
wird er trotzdem gescannt — die ausdrückliche Wahl hat Vorrang. Für
`PSEUDO_PATHS` gilt das nicht: Ein Startpfad darin wird abgelehnt.

Die Einträge gelten wörtlich: `[`, `*` und `?` in einem Ordnernamen sind normale
Zeichen. Führt ein Eintrag über einen Symlink, zählt dessen Ziel.

Beispiel für Wine-/Proton-/Steam-Installationen, die aus zehntausenden winzigen
Dateien bestehen und einen Systemscan enorm ausbremsen:

```bash
EXCLUDE_PATHS=(
    /opt/wine-staging
    "$HOME/.wine"
    "$HOME/.steam"
    "$HOME/.local/share/Steam"
)
```

### Ergebnisse

* **Protokoll:** `~/clamav_scan_JJJJMMTT_HHMMSS.log` — Kopfzeilen mit Pfad,
  Umfang (inkl. Btrfs-Subvolumes), Scanner, Flags, Dateizahl und übersprungenen
  Dateien, danach alle Funde, Lesefehler, verschwundenen und zu großen Dateien
  sowie eine Zusammenfassung mit Ergebnis. Existiert der Name schon, wird `_2`, `_3` …
  angehängt. Wird nach dem Lauf dem aufrufenden Benutzer übereignet, auch
  wenn das Skript unter `sudo` oder `doas` lief.
* **Quarantäne:** `~/clamav_quarantine`, Rechte `700`. Der Ordner wird bei
  späteren Scans automatisch übersprungen.
* **Abgebrochene Pakete:** `~/clamav_abbruch_part_XXXX_HHMMSS.list` — die
  vollständige Dateiliste des Pakets, damit sich der Rest gezielt nachscannen
  lässt (`$HOME` statt `~`: nach `=` expandiert die Shell die Tilde nicht):

  ```bash
  clamdscan --fdpass --file-list="$HOME/clamav_abbruch_part_aaad_141233.list"
  ```

### Exit-Codes

Der Exit-Code des Scanners steht in der Zusammenfassung und im Protokoll:

| Code | Bedeutung                                             |
| ---- | ----------------------------------------------------- |
| `0`  | nichts gefunden                                       |
| `1`  | Schadsoftware gefunden                                |
| `2`  | Fehler (u. a. nicht lesbare oder verschwundene Dateien, abgebrochene Pakete) |

Er allein entscheidet aber nicht über das Ergebnis, denn er kennt z. B. keine
Dateien, die schon beim Erfassen nicht lesbar waren:

| Ergebnis                               | Bedeutung                                  |
| -------------------------------------- | ------------------------------------------ |
| sauber                                 | jede gefundene Datei geprüft, kein Fund*   |
| unvollständig                          | kein Fund, aber nicht alles wurde geprüft  |
| fehlgeschlagen                         | keine einzige Datei wurde geprüft          |
| Schadsoftware gefunden                 | mindestens ein Fund, alles geprüft         |
| Schadsoftware gefunden (Scan unvollständig) | Funde **und** Lücken — Funde gehen vor |

\* Dateien, die während des Scans gelöscht oder verschoben wurden, zählen nicht
als Lücke, werden aber als „Verschwunden“ genannt. Fehlen sie, weil ihr Laufwerk
abgezogen oder ausgehängt wurde, ist das Ergebnis „unvollständig“.

Die Gründe stehen jeweils darunter und im Protokoll. Das Skript selbst endet
mit `0`, nach Strg+C mit `130`.

### Fehlerbehebung

**„clamd antwortet nicht.“**
Der Daemon lädt beim Start ~30–60 s die Signaturdatenbank. Prüfen mit
`systemctl status clamav-daemon` und `clamdscan --ping 3`. Bei wenig RAM
(< 1,5 GB frei) startet `clamd` unter Umständen gar nicht.

**Hinweis zu `MaxThreads`**
Erlaubt `clamd` weniger gleichzeitige Verbindungen als angefragt, werden
überzählige Anfragen verzögert bearbeitet, nicht abgelehnt. Für mehr Durchsatz
`MaxThreads` in `/etc/clamav/clamd.conf` erhöhen und den Dienst neu starten.

**Pakete brechen wegen Stillstand ab**
Typisch bei Wine-/Proton-/Steam-Bäumen und sehr großen Archiven. Optionen:
betroffene Pfade in `EXCLUDE_PATHS` aufnehmen, `STALL_TIMEOUT` erhöhen,
`CHUNK_SIZE` verkleinern oder in `clamd.conf` die Limits (`MaxScanSize`,
`MaxFileSize`, `MaxRecursion`, `MaxFiles`) anpassen.

**„über dem Limit von clamd, nicht geprüft“**
Entweder den Nachscan mit `clamscan` bestätigen oder das Limit dauerhaft anheben.
Es gilt der kleinere der beiden Werte, und erst nach einem Neustart des Dienstes
(Pfad und Dienstname wie unter Debian/Ubuntu):

```bash
sudo sed -i.bak -E 's/^(MaxFileSize|MaxScanSize) .*/\1 2000M/' /etc/clamav/clamd.conf
sudo systemctl restart clamav-daemon
```

**„für ClamAV zu groß“**
Dateien über 2000 MB kann ClamAV nicht prüfen, etwa Festplatten-Images oder
Filme. Wer sie bewusst auslassen will, trägt sie oder ihren Ordner in
`EXCLUDE_PATHS` ein. Aktive Auslagerungsdateien werden immer ausgelassen.

**Viele Lesefehler / übersprungene Dateien**
Ohne `sudo` sind die meisten Systemdateien nicht lesbar. Was schon beim Erfassen
nicht lesbar ist, wird übersprungen und als „Nicht lesbar, übersprungen: …“
gezählt; das Ergebnis lautet dann „unvollständig“.

**Der Balken erreicht keine 100 %**
Erwartetes Verhalten, wenn Pakete abgebrochen wurden: deren restliche Dateien
werden nie gezählt. Die Zusammenfassung zeigt „geprüft X von Y“.

**Ein separates `/home` wird nicht gescannt**
`-xdev` ist Standard. Liegt `/home` auf einer eigenen Partition, beim Umfang die
Frage nach eingehängten Dateisystemen mit `j` beantworten. Btrfs-Subvolumes
desselben Dateisystems werden ohnehin automatisch mitgescannt (das Skript nennt
sie vor dem Scan; dafür wird `findmnt` gebraucht). Snapshots unter
`/.snapshots` bleiben auch mit `j` draußen, siehe `SNAPSHOT_PATHS`.

**Die Restzeit springt**
Sie wird aus dem bisherigen Durchschnittstempo hochgerechnet und erst nach 10 s
mit Ergebnissen angezeigt. Große Dateien oder Archive gegen Ende verlängern den
Scan über die Schätzung hinaus.

### Sicherheitshinweise

* **ClamAV produziert Fehlalarme.** Der Löschmodus kann funktionierende System-
  dateien zerstören. Im Zweifel „nur melden“ wählen und Funde bei
  [VirusTotal](https://www.virustotal.com/) gegenprüfen.
* Ein Fund heißt nicht automatisch „infiziertes System“ — häufig sind es
  Testdateien, Windows-Malware in Wine-Präfixen oder Beispiele in Mailarchiven.
* Der Quarantäneordner enthält weiterhin die Originaldateien. Er liegt mit
  Rechten `700` im Home-Verzeichnis, ist aber kein sicherer Container.

### Bekannte Grenzen

* Dateinamen mit Zeilenumbruch lassen sich über `--file-list` nicht übergeben
  (Einschränkung von ClamAV, nicht des Skripts). Solche Dateien werden
  übersprungen, gezählt und im Ergebnis genannt.
* Kein Echtzeitschutz — das Skript ist ein On-Demand-Scanner.
* `clamdscan` nutzt die Limits aus `clamd.conf`. Das Skript berücksichtigt die
  Dateigröße. Archive mit zu viel Inhalt und Dateien, die zu lange dauern
  (`MaxFiles`, `MaxRecursion`, `MaxScanTime`), meldet `clamd` dagegen nur, wenn
  dort `AlertExceedsMax yes` steht — sonst gelten sie als geprüft. Im
  `clamscan`-Modus und im Nachscan ist das eingeschaltet, außer wenn Funde
  verschoben oder gelöscht werden: Dann träfe es auch diese Dateien.
* Die Restzeit ist eine Hochrechnung aus dem bisherigen Tempo, keine Garantie.
* Nur eingehängte Btrfs-Subvolumes werden automatisch mitgescannt; ZFS-Datasets
  oder bcachefs-Subvolumes zählen weiterhin als eigene Dateisysteme.

### Tests

```bash
python3 tests/run_tests.py
```

Startet beide Sprachfassungen in Temp-Verzeichnissen gegen Attrappen von
ClamAV, `sudo` und `systemd` — am System wird nichts verändert. Als normaler
Benutzer ausführen, nicht als root.

### Lizenz

MIT — siehe [LICENSE](LICENSE).

---

<a id="english"></a>

## English

### Why this script?

Turning `clamscan` loose on a whole system is unpleasant: no progress, no time
estimate, it walks into `/proc/kcore` and happily stalls on individual files for
minutes or forever. `clamdscan` is much faster but can neither exclude
directories nor work in parallel.

This script puts a usable front-end on top:

* **Live progress bar** with percentage, file counter, hit count, elapsed time
  and estimated time remaining — fed from ClamAV's running output, without a
  second directory traversal. The bar adapts to the terminal width.
* **Parallel `clamdscan` mode**: the file list is split into chunks that several
  independent `clamdscan` processes work through at the same time.
* **Stall detection**: a chunk that has not written a single new result line for
  `STALL_TIMEOUT` seconds is terminated on purpose — and the script reports
  **exactly which file** it got stuck on.
* **Explicit file list** instead of a raw path: pseudo filesystems (`/proc`,
  `/sys`, `/dev`, `/run`, `/snap`), snapshots and your own exclusions are safely
  skipped; unreadable files are counted instead of silently dropped.
* **Honest result**: "clean" is only reported if every file found was actually
  checked. Otherwise the result is "incomplete", together with the reasons.
* **Large files, too**: `clamd` skips files above its size limit (often 25 MB)
  and reports them as "OK" all the same. The script notices this and, if you
  want, checks them with `clamscan` at the end.
* **Btrfs-aware**: subvolumes of the same filesystem (e.g. `/home`, `/var` on
  Fedora and openSUSE) are included automatically.
* **Automatic preparation**: signature update, starting `clamd` (service names of
  Debian, Fedora, Arch and openSUSE), distribution detection and optional ClamAV
  installation — via `sudo` or `doas`.
* **Clean abort**: Ctrl+C terminates the whole process hierarchy and removes
  temporary files.

### Sample output

```
====================================
   ClamAV — interactive scan v1.3.2
====================================
1) Scan the internal system (/)
2) Scan an external drive
3) Scan an arbitrary directory
4) Quit
Choice: 1

Update virus signatures? [Y/n]: y
...
Collecting files (may take a while on large volumes) ...
To be scanned: 612483 files

Scan running — press Ctrl+C to abort.
/home/user/Downloads/test.exe: Win.Test.EICAR_HDB-1 FOUND
[#################-------]  74% (453901/612483) — 1 hit(s) — 41:07, ~14:12 left
```

### Requirements

| Component        | Note                                                          |
| ---------------- | ------------------------------------------------------------- |
| **Bash ≥ 4.4**   | for associative arrays, `wait -n` and `mapfile -d`             |
| **ClamAV**       | `clamscan` and/or `clamdscan` (+ `clamav-daemon` recommended)  |
| **coreutils**    | `split`, `timeout`, `stdbuf`, `nproc`, `realpath`, `stat`, `stty`, `wc` |
| **findutils**    | GNU `find` (`-readable`, `-xdev`, `-fprint`)                   |
| **procps**       | `pkill` — without it aborting is less clean                    |
| **util-linux**   | `script` (optional, forces line-buffered ClamAV output), `findmnt` (optional, for Btrfs subvolumes) |
| **systemd**      | optional, to start/stop `clamd` and `freshclam`                |
| **sudo** / **doas** | optional; as root the script works without it               |

Tested on Debian/Ubuntu; Fedora, Arch and openSUSE are handled for installation
and service startup.

### Installation

```bash
git clone https://github.com/bluhtsturm/clamav-interactive-scan.git
cd clamav-interactive-scan
chmod +x antivirus_de.sh antivirus_en.sh
```

The script can install ClamAV on first start; manually it is:

```bash
sudo apt install clamav clamav-daemon       # Debian/Ubuntu
sudo dnf install clamav clamav-update clamd # Fedora
sudo pacman -S clamav                       # Arch
sudo zypper install clamav                  # openSUSE
```

Optionally make it available system-wide:

```bash
sudo install -m 755 antivirus_en.sh /usr/local/bin/antivirus
```

### Usage

```bash
./antivirus_en.sh        # user context: reads only what your account may read
sudo ./antivirus_en.sh   # recommended for a system scan (/), doas works too
```

The script walks you through these questions:

1. **What to scan?** System (`/`), an external drive (from `/media/$USER` or
   `/run/media/$USER`) or an arbitrary path.
2. **Update signatures?** Stops the freshclam service if needed
   (`clamav-freshclam` or `freshclam`), runs `freshclam` and starts the service
   again afterwards. If that fails, it is reported and retried on exit.
3. **What to do with detections:** report only (default), move to quarantine or
   delete. Deleting must be confirmed by typing `DELETE` (German version:
   `LOESCHEN`). If the quarantine folder is not usable, the scan only reports.
4. **Use `clamdscan`?** Starts `clamd` if needed and waits until the daemon
   answers. If that fails it falls back to `clamscan` automatically.
5. **Parallel connections** (`clamdscan` only): defaults to `nproc`.
6. **Check larger files with `clamscan` at the end?** Only with `clamdscan`, and
   only if its limit is below 2000 MB. This second scan merely reports
   detections, it does not move or delete anything, and needs a good 1 GB of
   additional RAM. Without it these files count as a gap.
7. **Also scan mounted filesystems?** Without this the scan stays on the
   filesystem of the starting path via `-xdev` — a separate `/home` partition or
   a USB stick is then **not** included. Mounted Btrfs subvolumes of the **same**
   filesystem (the default on Fedora and openSUSE: `/home`, `/var`, `/opt` …)
   are included automatically and listed before the scan; snapshots stay out.

Abort any time with **Ctrl+C**: workers are terminated, temporary files removed,
and the log written so far is kept.

### How the parallel scan works

```
   find -> file list
              |
        split -l CHUNK_SIZE
              |
   part_aaaa  part_aaab  part_aaac ...      (chunks)
        |          |          |
   clamdscan  clamdscan  clamdscan          (at most THREADS at a time)
        |          |          |
   part_*.out  part_*.out  part_*.out       (one output file each)
              |
        monitor loop (1 s tick)
        - reads new lines
        - draws the progress bar
        - detects chunks without progress
```

The reasoning behind it:

* **No `clamdscan -m` (multiscan).** Multiscan opens a very large number of file
  descriptors within a *single* connection and is the most likely cause of
  hangs. Several independent processes are used instead — exactly the model
  `clamd`'s `MaxThreads` is designed for.
* **Each worker writes to its own file.** On a shared stdout, lines from several
  processes can interleave mid-line.
* **Progress, not total runtime, is the criterion.** A slow machine may take as
  long as it likes as long as something is happening. Only genuine standstill is
  aborted.
* **Only complete lines are evaluated.** `wc -l` counts newline-terminated lines
  only, so a line that has just been started is automatically deferred to the
  next round.

### Configuration

At the top of the script:

| Variable        | Default  | Meaning                                                        |
| --------------- | -------- | -------------------------------------------------------------- |
| `CHUNK_SIZE`    | `2000`   | files per chunk. Smaller = finer progress, more process starts  |
| `STALL_TIMEOUT` | `900`    | seconds without a new result line before a chunk counts as stuck |
| `BATCH_TIMEOUT` | `28800`  | absolute limit per chunk (last resort, should never trigger)    |
| `EXCLUDE_PATHS` | empty    | additional paths that are skipped*                              |
| `SNAPSHOT_PATHS`| `/.snapshots` | snapshot trees (snapper), skipped*                         |
| `PSEUDO_PATHS`  | `/proc /sys /dev /run /snap` | pseudo filesystems, never scanned           |
| `REMOVABLE_PATHS` | `/run/media` | the exception: USB drives are mounted here                |
| `CLAMD_CONFS`     | see script | possible places of `clamd.conf`; the first readable one counts |
| `MAX_FILE_MB`     | `2000`   | largest file for `clamscan`. ClamAV cannot do more (its limit is just below 2 GiB) |

\* A scan that starts **inside** such a path (or inside the quarantine) still
scans it — the explicit choice wins. This does not apply to `PSEUDO_PATHS`: a
start path inside them is refused.

Entries are taken literally: `[`, `*` and `?` in a folder name are ordinary
characters. If an entry runs through a symlink, its target counts.

Example for Wine/Proton/Steam installations, which consist of tens of thousands
of tiny files and slow a system scan down enormously:

```bash
EXCLUDE_PATHS=(
    /opt/wine-staging
    "$HOME/.wine"
    "$HOME/.steam"
    "$HOME/.local/share/Steam"
)
```

### Results

* **Log:** `~/clamav_scan_YYYYMMDD_HHMMSS.log` — header with path, scope
  (including Btrfs subvolumes), scanner, flags, file count and skipped files,
  then every detection, read error, vanished and oversized file plus a summary
  with the result. If the name is already taken, `_2`, `_3` … is appended. Ownership is handed to the
  calling user after the run, even when the script ran under `sudo` or `doas`.
* **Quarantine:** `~/clamav_quarantine`, mode `700`. Later scans skip this
  folder automatically.
* **Aborted chunks:** `~/clamav_aborted_part_XXXX_HHMMSS.list` — the complete
  file list of that chunk, so the remainder can be rescanned deliberately
  (`$HOME` rather than `~`: the shell does not expand a tilde after `=`):

  ```bash
  clamdscan --fdpass --file-list="$HOME/clamav_aborted_part_aaad_141233.list"
  ```

### Exit codes

The scanner's exit code is shown in the summary and written to the log:

| Code  | Meaning                                                    |
| ----- | ---------------------------------------------------------- |
| `0`   | nothing found                                              |
| `1`   | malware found                                              |
| `2`   | errors (e.g. unreadable or vanished files, aborted chunks) |

It does not decide the result on its own, because it knows nothing about files
that were already unreadable while collecting, for example:

| Result                          | Meaning                                        |
| ------------------------------- | ---------------------------------------------- |
| clean                           | every file found was checked, no detection*    |
| incomplete                      | no detection, but not everything was checked   |
| failed                          | not a single file was checked                  |
| malware found                   | at least one detection, everything was checked |
| malware found (scan incomplete) | detections **and** gaps — detections go first  |

\* Files that were deleted or moved during the scan do not count as a gap, but
are listed as "Vanished". If they are missing because their drive was unplugged
or unmounted, the result is "incomplete".

The reasons are listed below the result and in the log. The script itself exits
with `0`, or with `130` after Ctrl+C.

### Troubleshooting

**"clamd is not responding."**
The daemon needs ~30–60 s to load the signature database at startup. Check with
`systemctl status clamav-daemon` and `clamdscan --ping 3`. With little RAM
(< 1.5 GB free) `clamd` may not start at all.

**The `MaxThreads` note**
If `clamd` allows fewer concurrent connections than requested, excess requests
are queued rather than rejected. For more throughput raise `MaxThreads` in
`/etc/clamav/clamd.conf` and restart the service.

**Chunks abort because of a stall**
Typical for Wine/Proton/Steam trees and very large archives. Options: add the
affected paths to `EXCLUDE_PATHS`, raise `STALL_TIMEOUT`, lower `CHUNK_SIZE`, or
adjust the limits in `clamd.conf` (`MaxScanSize`, `MaxFileSize`, `MaxRecursion`,
`MaxFiles`).

**"above the limit of clamd, not checked"**
Either accept the second scan with `clamscan` or raise the limit permanently. The
smaller of the two values applies, and only after a restart of the service (path
and service name as on Debian/Ubuntu):

```bash
sudo sed -i.bak -E 's/^(MaxFileSize|MaxScanSize) .*/\1 2000M/' /etc/clamav/clamd.conf
sudo systemctl restart clamav-daemon
```

**"too large for ClamAV"**
ClamAV cannot check files above 2000 MB, such as disk images or movies. To leave
them out on purpose, add them or their directory to `EXCLUDE_PATHS`. Active swap
files are always left out.

**Lots of read errors / skipped files**
Without `sudo` most system files are unreadable. Whatever is unreadable while
the file list is built is skipped and counted as "Not readable, skipped: …";
the result is then "incomplete".

**The bar never reaches 100%**
Expected when chunks were aborted: their remaining files are never counted. The
summary shows "scanned X of Y".

**A separate `/home` is not scanned**
`-xdev` is the default. If `/home` is a partition of its own, answer the scope
question about mounted filesystems with `y`. Btrfs subvolumes of the same
filesystem are included automatically anyway (the script lists them before the
scan; this needs `findmnt`). Snapshots under `/.snapshots` stay out even with
`y`, see `SNAPSHOT_PATHS`.

**The remaining time jumps around**
It is extrapolated from the average speed so far and only shown after 10 s of
results. Large files or archives near the end make the scan take longer than
estimated.

### Safety notes

* **ClamAV produces false positives.** Delete mode can destroy perfectly good
  system files. When in doubt choose "report only" and cross-check detections on
  [VirusTotal](https://www.virustotal.com/).
* A detection does not automatically mean an infected system — often it is test
  files, Windows malware inside Wine prefixes, or samples in mail archives.
* The quarantine folder still contains the original files. It sits in your home
  directory with mode `700`, but it is not a secure container.

### Known limitations

* File names containing a newline cannot be passed via `--file-list` (a ClamAV
  limitation, not one of this script). Such files are skipped, counted and
  mentioned in the result.
* No real-time protection — this is an on-demand scanner.
* `clamdscan` uses the limits from `clamd.conf`. The script takes the file size
  into account. Archives with too much in them and files that take too long
  (`MaxFiles`, `MaxRecursion`, `MaxScanTime`), however, are only reported by
  `clamd` if that file says `AlertExceedsMax yes` — otherwise they count as
  checked. In `clamscan` mode and in the second scan this is switched on, except
  when detections are moved or deleted: it would affect these files as well.
* The remaining time is an extrapolation from the speed so far, not a promise.
* Only mounted Btrfs subvolumes are included automatically; ZFS datasets or
  bcachefs subvolumes still count as separate filesystems.

### Tests

```bash
python3 tests/run_tests.py
```

Runs both language versions in temp directories against stand-ins for ClamAV,
`sudo` and `systemd` — nothing on the system is changed. Run them as a normal
user, not as root.

### License

MIT — see [LICENSE](LICENSE).
