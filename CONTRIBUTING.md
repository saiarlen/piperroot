# Contributing to PiperRoot

Bug reports, documentation fixes, parser improvements, and reproducible synthetic examples are welcome.

## Report an issue

Check [existing issues](https://github.com/saiarlen/piperroot/issues) before opening a new one. Include your PiperRoot version, Linux distribution and architecture, scan mode, and the behavior you expected. A short synthetic example is helpful. Replace credentials, customer data, and other private details before sharing any output.

## Send a pull request

1. Fork the repository and create a branch from `main`.
2. Keep the change focused. Format changed Go files with `gofmt` and run `go vet ./...` for Go changes.
3. Check scan behavior in an isolated Docker container or VM using synthetic evidence. The [development guide](docs/development.md) has a smoke test. For report changes, check that the output explains any coverage gaps.
4. Open a pull request against `main`. Explain the problem, what changed, and how you verified it.

Keep logs from live servers, raw investigations, and credentials out of issues and pull requests. Contributions are made under the project's [MIT License](LICENSE).
