# PiperRoot

[![Latest release](https://img.shields.io/github/v/release/saiarlen/piperroot?style=flat-square&color=427757)](https://github.com/saiarlen/piperroot/releases/latest)
[![Linux AMD64 and ARM64 builds](https://img.shields.io/badge/Linux-AMD64%20%2F%20ARM64-4f6d62?style=flat-square)](https://github.com/saiarlen/piperroot/releases/latest)
[![MIT license](https://img.shields.io/badge/License-MIT-587547?style=flat-square)](LICENSE)
[![Contributions welcome](https://img.shields.io/badge/PRs-welcome-427757?style=flat-square)](CONTRIBUTING.md)
[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-a34f7d?style=flat-square&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/saiarlen)

**Linux server forensics and threat hunting from one Go binary.** Investigate suspicious web requests, files, and activity through a guided SSH scan. Review findings and coverage in the same terminal.

**[Project site and report demo](https://saiarlen.github.io/piperroot/)** · [Install](#install-or-update) · [Latest release](https://github.com/saiarlen/piperroot/releases/latest) · [User guide](docs/user-guide.md)

[![PiperRoot’s sample terminal report showing three example sites, findings, and coverage status](.github/images/piperroot-report.png)](https://saiarlen.github.io/piperroot/#results)

## What PiperRoot does

- **Discover sites and services.** Use Nginx virtual hosts to find sites, including on Hestia and CloudPanel.
- **Check files and logs.** Look for suspicious PHP, JavaScript, and uploads. Read current and rotated web logs, including supported Apache logs, and available MySQL or MariaDB logs.
- **See what the scan found.** Review findings, flagged requests, and incomplete checks by site. A Full Scan saves a plain-language site report and 15 CSVs for follow-up.

## Install or update

When `install.sh` appears in the [latest release assets](https://github.com/saiarlen/piperroot/releases/latest), paste the whole block into your Linux SSH terminal.

```sh
(
  piperroot_installer=$(mktemp) || exit 1
  trap 'rm -f -- "$piperroot_installer"' EXIT
  curl -fsSL --proto '=https' -o "$piperroot_installer" \
    https://github.com/saiarlen/piperroot/releases/latest/download/install.sh &&
    sudo sh "$piperroot_installer"
)
```

The block downloads the installer before running it. The installer selects the Linux binary for your architecture, checks it against the release's `SHA256SUMS`, and installs it at `/opt/piperroot/piperroot`. It opens the scan menu in an interactive terminal. Run the same block to update. Earlier reports stay in their own run directories.

## Run a scan

To open the scan menu again, run `sudo /opt/piperroot/piperroot`. Press **d** for **Dry Scan** to preview sites and log availability. Press **f** for **Full Scan** to check site files, current and rotated web logs, available MySQL or MariaDB logs, and running processes. Full Scan also starts with **f** from the Dry Scan results.

The Full Scan report opens in the same terminal. Use **↑/↓** to select a site and **Enter** for request outcomes, coverage gaps, and findings. Press **Esc** to return to the site list, then **i** for inventory or **r** for saved report paths. Press **q** to exit. `--non-interactive` runs the Full Scan with text progress and saves the same reports.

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

Full Scan saves `site-report.txt` and the CSVs under `/opt/piperroot/evidence/<run>/` for the standard installation. If the folder beside the binary is unsafe or unavailable, reports go under `/root/piperroot-evidence/<run>/`. Press **r** in the terminal report to see the actual path. Use `--output` to choose a different private directory. To reopen a report, run `sudo /opt/piperroot/piperroot open "/absolute/path/to/run"` with the folder containing `site-report.txt`.

Start with log status and any coverage gaps in the site details. When present, the SQL injection summary counts distinct flagged requests in the collected logs and shows their HTTP responses. Database execution or impact requires supporting application or database evidence.

| Question | Reports |
| --- | --- |
| What did the scan cover or miss? | `summary.csv`, `investigation-gaps.csv` |
| Which applications and processes were present? | `applications.csv`, `services.csv` |
| What deserves review first? | `critical-findings.csv`, `all-findings.csv` |
| What happened around that time? | `attack-timeline.csv`, `ssh.csv`, `processes.csv`, `network.csv` |
| Is there evidence of database activity? | `databases.csv`, `suspicious-queries.csv` |
| Which files or persistence mechanisms need inspection? | `malware.csv`, `file-changes.csv`, `persistence.csv` |

The [user guide](docs/user-guide.md) walks through a scan and its results. The [investigation guide](docs/investigation.md) covers deeper collection and review. The [development guide](docs/development.md) covers builds, isolated testing, and release workflows.

## Contribute or support

Bug reports, documentation updates, and pull requests are welcome. Start with the [contribution guide](CONTRIBUTING.md) for tips on sharing a useful synthetic example. If PiperRoot helps you investigate a server, you can [star the project](https://github.com/saiarlen/piperroot) or [sponsor its development](https://github.com/sponsors/saiarlen).

PiperRoot's source is available under the [MIT License](LICENSE). Third-party dependencies retain their own licenses.
