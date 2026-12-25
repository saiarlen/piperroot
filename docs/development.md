# Build and validate PiperRoot

Use the Go toolchain specified in [go.mod](../go.mod). Run the following commands from the repository root. The release targets are Linux AMD64 and ARM64. Each executable embeds the default configuration, detection rules and time zone data.

## Build

```sh
set -eu
go mod download
go mod verify
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build \
    -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" \
    -o "dist/piperroot-$arch" .
done
```

Local builds use the development version string. The release workflow sets the version at link time. Store development builds separately if you need to preserve existing binaries in `dist/`.

## Test in isolation

This smoke test requires Docker and a locally available `debian:bookworm-slim` image. It mounts a temporary copy of the binary and creates synthetic evidence inside the container. Reports disappear when the container exits.

```sh
set -eu
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Unsupported host architecture" >&2; exit 1 ;;
esac
lab=$(mktemp -d /tmp/piperroot-lab.XXXXXXXX)
lab=$(cd "$lab" && pwd -P)
install -m 755 "dist/piperroot-$arch" "$lab/piperroot"
docker run --rm --pull never --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65534:65534 \
  --tmpfs /tmp:rw,nosuid,nodev,noexec,size=2g \
  --mount "type=bind,src=$lab/piperroot,dst=/piperroot,readonly" \
  debian:bookworm-slim sh -ec '
    mkdir /tmp/input
    echo "{\"timestamp\":\"2026-01-01T00:00:00Z\",\"message\":\"synthetic app event\"}" \
      > /tmp/input/app.log
    /piperroot --root /tmp/input --host lab-web --non-interactive --output /tmp/evidence
    test -s /tmp/evidence/*/.complete
    set -- /tmp/evidence/*/*.csv
    test "$#" = 15
  '
printf 'Disposable test files are in %s\n' "$lab"
```

The regression suite and its synthetic fixtures are kept in the local workspace. Release builds on GitHub run static checks, check each binary’s version and scan for known dependency vulnerabilities.

### Repository inputs

- [Default settings](../configs/default.json) and [built-in rules](../rules/builtin.json) ship in the binary. The other JSON configurations are examples used by tests.
- [Rule schema](../schemas/rules.schema.json) describes the custom JSON array accepted by `advanced analyze --rules`. Rules require unique IDs, supported scopes and valid Go regular expressions. A file ending in `.sigma.json` uses the restricted Sigma reader instead.

## Release from GitHub

1. In GitHub, open **Releases → Draft a new release**. Choose the target commit or branch containing the workflow. Select or create the tag in the same form, for example `v1.0.0`. No local tag command is needed.
2. Write the release notes and click **Publish release** when ready. Publishing a release or pre-release starts the workflow. Saving a draft, pushing code or pushing a tag alone leaves it idle.
3. Follow **Build PiperRoot release assets** in Actions. The release page is visible while the jobs run. After both architectures pass their checks, the workflow generates and verifies attestations, then attaches `piperroot-amd64`, `piperroot-arm64` and `SHA256SUMS` to that release. It preserves your title and notes.

The release tag supplies the binary version. A tag of `v1.0.0` produces `1.0.0`. If a job fails, check the Actions log and the assets already present before retrying. The workflow does not overwrite existing files.

This flow requires a repository that permits adding assets after publication and supports GitHub artifact attestations. [Immutable releases](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository) require attaching files before publishing.

Before staging changes, inspect `git status --short --untracked-files=all`. Keep raw cases, local settings, credentials, binaries and report bundles outside the source tree. The [ignore rules](../.gitignore) cover common names, but custom output locations can contain other sensitive files.
