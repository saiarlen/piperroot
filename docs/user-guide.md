# PiperRoot user guide

## Install on your server

Open an SSH terminal on your Linux server. PiperRoot supports x86-64 and ARM64. You need `curl` and access to `sudo`.

When `install.sh` is available on the [latest release](https://github.com/saiarlen/piperroot/releases/latest), paste the whole block into your SSH terminal.

```sh
(
  piperroot_installer=$(mktemp) || exit 1
  trap 'rm -f -- "$piperroot_installer"' EXIT
  curl -fsSL --proto '=https' -o "$piperroot_installer" \
    https://github.com/saiarlen/piperroot/releases/latest/download/install.sh &&
    sudo sh "$piperroot_installer"
)
```

The block downloads the installer before running it. The installer chooses your binary and checks its checksum. Run the same block to update PiperRoot. Your previous reports stay in their own folders.

In an interactive SSH terminal, the installer opens the scan menu. If you see an installation message or want to start PiperRoot again, run the installed binary.

```sh
sudo /opt/piperroot/piperroot
```

## Choose a scan

| Key | Scan | What it does |
| --- | --- | --- |
| **d** | Dry Scan | Previews the Nginx sites and logs PiperRoot can see. |
| **f** | Full Scan | Checks site files, available logs, and running processes, then saves a report. |

PiperRoot detects sites through Nginx configuration, including on Hestia and CloudPanel. Full Scan checks selected website files, current and rotated web logs, and available MySQL or MariaDB logs. It can also check supported Apache logs used by those sites.

For Nginx sites, Full Scan checks configured aliases, inherited logs, and supported app folders and open log files behind verified local listeners. The site details show when a configured local backend had no listener. Shared log records with no site identity stay in the server-wide results.

## Read the report

When Full Scan finishes, select a website with **↑/↓** and press **Enter**.

1. **Check coverage.** Read the log status in site details. When **Why checks were incomplete** appears, it explains coverage gaps. You can also read `investigation-gaps.csv` from any Full Scan.
2. **Read request outcomes.** When present, the SQL injection summary shows how the server responded to flagged requests. Earlier versions list alerts in `suspicious-queries.csv`. Check application or database records for evidence that a request affected data.
3. **Review findings.** Start with critical findings and those with related evidence. Use the source and record number to locate the original observation.

Press **Esc** to return to the site list. From there, press **i** for inventory or **r** for report files. Press **q** to exit.

## Find or reopen the files

The standard install saves Full Scan reports under `/opt/piperroot/evidence/<run>/`. If the folder beside the binary is unsafe or unavailable, PiperRoot saves them under `/root/piperroot-evidence/<run>/`. Press **r** from the site list to see the saved file paths.

| File | What it shows |
| --- | --- |
| `site-report.txt` | A plain-language website summary |
| `all-findings.csv` | Alerts, source paths, and record numbers |
| `investigation-gaps.csv` | Collection and parsing limits |

Find the path ending in `site-report.txt`. Remove `/site-report.txt` and replace `/absolute/path/to/run` with the remaining folder.

```sh
sudo /opt/piperroot/piperroot open "/absolute/path/to/run"
```

Keep the report folder private. If you need to retain the original evidence files for deeper analysis, see the [investigation guide](investigation.md#choose-a-scope).

## Run without the menu

Use this in a script or when you want text progress. The Full Scan saves its reports when it finishes.

```sh
sudo /opt/piperroot/piperroot --non-interactive
```
