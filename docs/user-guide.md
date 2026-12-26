# PiperRoot user guide

## Install on your server

Open an SSH terminal on your Linux server. PiperRoot supports x86-64 and ARM64. You need `curl` and access to `sudo`.

Run the installer when `install.sh` is available on the [latest release](https://github.com/saiarlen/piperroot/releases/latest).

```sh
curl -fsSL https://github.com/saiarlen/piperroot/releases/latest/download/install.sh | sudo sh
```

The installer chooses your binary, checks its checksum, and opens the scan menu. Run the same command to update PiperRoot. Your previous reports stay in their own folders.

Use the installed binary to start PiperRoot again.

```sh
sudo /opt/piperroot/piperroot
```

## Choose a scan

| Key | Scan | What it does |
| --- | --- | --- |
| **d** | Dry Scan | Previews the Nginx sites and logs PiperRoot can see. |
| **f** | Full Scan | Checks site files, available logs, and running processes, then saves a report. |

PiperRoot detects sites through Nginx configuration, including on Hestia and CloudPanel. Full Scan checks selected website files, current and rotated web logs, and available MySQL or MariaDB logs. It can also check supported Apache logs used by those sites.

## Read the report

When Full Scan finishes, select a website with **↑/↓** and press **Enter**.

1. **Check coverage.** Open **Why checks were incomplete** to see whether a file, log, or database record was unavailable.
2. **Read request outcomes.** If requests match SQL injection patterns, the report shows how those recorded requests were answered. Check application or database records for evidence that a request changed or read data.
3. **Review findings.** Start with critical findings and those with related evidence. Use the source and record number to locate the original observation.

Press **Esc** to go back, **i** for inventory, **r** for report files, or **q** to exit.

## Find or reopen the files

The standard install saves Full Scan reports under `/opt/piperroot/evidence/<run>/`. Press **r** in the report to see the exact path.

| File | What it shows |
| --- | --- |
| `site-report.txt` | A plain-language website summary |
| `all-findings.csv` | Alerts, source paths, and record numbers |
| `investigation-gaps.csv` | Collection and parsing limits |

Replace `/absolute/path/to/run` with the directory shown in your results.

```sh
sudo /opt/piperroot/piperroot open /absolute/path/to/run
```

Keep the report folder private. If you need to retain the original evidence files for deeper analysis, see the [investigation guide](investigation.md#choose-a-scope).

## Run without the menu

Use this in a script or when you want text progress. The Full Scan saves its reports when it finishes.

```sh
sudo /opt/piperroot/piperroot --non-interactive
```
