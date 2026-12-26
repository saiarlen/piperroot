# PiperRoot

PiperRoot investigates a Linux server from one Go binary. It inventories sites and services, scans selected files and logs, and shows what it found in the terminal. Each Full Scan saves a plain-language site report and 15 CSVs for further review.

The guided scan discovers sites from Nginx virtual hosts, with or without a hosting panel. It can check Apache logs referenced by those sites and available MySQL or MariaDB logs. A shared log or listener may remain unattributed.

## Install or update

When `install.sh` appears in the [latest release assets](https://github.com/saiarlen/piperroot/releases/latest), run this in your Linux SSH terminal.

```sh
curl -fsSL https://github.com/saiarlen/piperroot/releases/latest/download/install.sh | sudo sh
```

The installer selects the Linux binary for your architecture, checks it against the release's `SHA256SUMS`, and installs it at `/opt/piperroot/piperroot`. It opens the scan menu in an interactive terminal. Run the same installer to update an existing installation. Earlier reports stay in their own run directories.

## Run a scan

To open the scan menu again, run `sudo /opt/piperroot/piperroot`. Press **d** for **Dry Scan** to preview sites and log availability. Press **f** for **Full Scan** to check site files, current and rotated web logs, available MySQL or MariaDB logs, and running processes. Full Scan also starts with **f** from the Dry Scan results.

The Full Scan report opens in the same terminal. Use **↑/↓** to select a site and **Enter** to see request outcomes, coverage gaps, and findings. Press **i** for inventory, **r** for saved report paths, or **q** to exit. `--non-interactive` runs the Full Scan with text progress and saves the same reports.

The guided Full Scan saves findings, related activity, inventory, and coverage. It removes temporary working files after reporting. Use [advanced collection](docs/investigation.md#choose-a-scope) when you need a raw evidence case.

## Choose the binary manually

Run `uname -m` on the target host.

| Result | Linux binary |
| --- | --- |
| `x86_64` | `piperroot-amd64` |
| `aarch64` or `arm64` | `piperroot-arm64` |

The binaries are statically linked. Go is required only to [build from source](docs/development.md). Local release builds and checksums belong in `dist/` and stay out of Git.

## Preview the advanced server-wide scope

With a verified binary saved as `piperroot` in a private directory, preview the server-wide collection paths and limits.

```sh
chmod 700 ./piperroot
./piperroot --version
./piperroot advanced plan --live --mode full
```

Use `advanced collect --live --mode full --output DIR` for a server-wide evidence case. Live reads can change access times. Keep reports and raw cases in a private directory outside website roots and shared folders.

## Read the results

Full Scan saves `site-report.txt` and the CSVs under `/opt/piperroot/evidence/<run>/` for the standard installation. Use `--output` to choose a different private directory for runs. To reopen a report, run `sudo /opt/piperroot/piperroot open /absolute/path/to/run` with the directory shown in the scan results.

Start with **Why checks were incomplete** in the site details. The SQL injection summary counts distinct flagged requests in the collected logs and shows their HTTP responses. Database execution or impact requires supporting application or database evidence.

| Question | Reports |
| --- | --- |
| What did the scan cover or miss? | `summary.csv`, `investigation-gaps.csv` |
| Which applications and processes were present? | `applications.csv`, `services.csv` |
| What deserves review first? | `critical-findings.csv`, `all-findings.csv` |
| What happened around that time? | `attack-timeline.csv`, `ssh.csv`, `processes.csv`, `network.csv` |
| Is there evidence of database activity? | `databases.csv`, `suspicious-queries.csv` |
| Which files or persistence mechanisms need inspection? | `malware.csv`, `file-changes.csv`, `persistence.csv` |

The [investigation guide](docs/investigation.md) covers collection scope, database visibility, integrity checks, and cross-server correlation. The [development guide](docs/development.md) covers builds, a synthetic Docker smoke test, and the GitHub release workflow.
