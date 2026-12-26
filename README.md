# PiperRoot

PiperRoot investigates a Linux server from one Go binary. It inventories services and applications, scans selected files and logs, and connects related events in a UTC timeline. Review the results in the terminal or open the 15 CSV reports in the run directory.

It works with or without a hosting panel. For example, on an Ubuntu host serving PHP and Python sites, PiperRoot can use Nginx virtual hosts, application files and listening processes to separate the sites. A shared log or listener may remain unattributed.

## Start a site scan

For a release that includes the installer, run this in your Linux SSH terminal.

```sh
curl -fsSL https://github.com/saiarlen/piperroot/releases/latest/download/install.sh | sudo sh
```

Choose **Dry Scan** to see which Nginx sites and logs are available. Choose **Full Scan** to check their site files, current and rotated logs, and available MySQL or MariaDB logs. The results open in the same terminal. Select a site and press **Enter** for details, **i** for inventory, or **r** for saved report paths.

The plain-language report is saved automatically as `site-report.txt`. Its location appears on the results screen. Database access in this flow comes from local logs and discovered configuration hints. Check the database coverage for each site before drawing conclusions from a missing finding.

Full Scan saves findings, related activity, service and site inventory, and coverage. It removes its working files when it exits. Use the advanced collection command if you need a raw evidence case.

## Choose the binary manually

Run `uname -m` on the target host.

| Result | Linux binary |
| --- | --- |
| `x86_64` | `piperroot-amd64` |
| `aarch64` or `arm64` | `piperroot-arm64` |

The binaries are statically linked. Go is required only to [build from source](docs/development.md). Local release builds and checksums belong in `dist/` and stay out of Git.

## Preview the advanced server-wide scope

Use a private directory outside any website or shared folder. Verify the selected binary against a trusted checksum before running it with elevated privileges. Save it as `piperroot` and make it executable.

```sh
chmod 700 ./piperroot
./piperroot --version
./piperroot advanced plan --live --mode full
sudo ./piperroot
```

The advanced plan lists the server-wide paths and configured limits. The default interactive command opens the site scan chooser. Use `advanced collect --live --mode full --output DIR` for a server-wide evidence case or `--non-interactive` to run the guided Full Scan without its terminal interface.

**Keep the entire evidence folder private.** Raw files may contain credentials, personal data and application secrets. Live reads can change access times. PiperRoot does not quarantine files, stop services or repair the host.

### Try it with synthetic evidence

With the Linux binary at `./piperroot`, run this example in an isolated container or VM. It needs no root privileges.

```sh
lab=$(mktemp -d)
mkdir "$lab/input"
printf '%s\n' '{"timestamp":"2026-01-01T00:00:00Z","message":"synthetic app event"}' \
  > "$lab/input/app.log"
./piperroot --root "$lab/input" --host lab-web \
  --output "$lab/evidence" --non-interactive
```

Read the run path printed after `Reports`.

## Read the results

By default, each scan creates a new `evidence/<run>/` beside the executable. Use `--output` to choose a different private parent for runs. Reopen a run with `./piperroot open /absolute/path/to/run` as the account that owns the evidence.

| Question | Reports |
| --- | --- |
| What did the scan cover or miss? | `summary.csv`, `investigation-gaps.csv` |
| Which applications and processes were present? | `applications.csv`, `services.csv` |
| What deserves review first? | `critical-findings.csv`, `all-findings.csv` |
| What happened around that time? | `attack-timeline.csv`, `ssh.csv`, `processes.csv`, `network.csv` |
| Is there evidence of database activity? | `databases.csv`, `suspicious-queries.csv` |
| Which files or persistence mechanisms need inspection? | `malware.csv`, `file-changes.csv`, `persistence.csv` |

Start with the gaps. A completed run can have `partial collection=true`. A missing path, unreadable file or collection limit can leave evidence unavailable. A suspicious request alone cannot establish successful exploitation.

The [investigation guide](docs/investigation.md) covers collection scope, database visibility, integrity checks and cross-server correlation. The [development guide](docs/development.md) covers builds, isolated testing and the release workflow.
