# Contributing

Issues and pull requests are welcome. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

1. Branch from `main`; direct commits to `main` are not accepted.
2. Keep the change focused and add a test for new logic. Table-driven tests such as [internal/utils/target_test.go](internal/utils/target_test.go) are the model.
3. Run the checks:

   ```bash
   go test -race -count=1 ./...
   go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run
   npm ci --ignore-scripts && npm test
   ```

4. List changes users will notice under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
5. Open a pull request. CI must be green and review findings resolved before merge.

Coding standards, the project layout and the full test matrix are in [docs/development.md](docs/development.md).

Never dial a user-supplied host directly (use `utils.DialTarget`), and send every value written to `innerHTML` through `escapeHTML`.

Report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues.
