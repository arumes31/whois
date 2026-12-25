## What and why

<!-- What changes, and which problem it solves. Link the issue: Fixes #123 -->

## Checks

- [ ] `go test -race -count=1 ./...` and `golangci-lint run` pass
- [ ] `npm test` passes (only for changes in `static/`, `templates/` or `scripts/`)
- [ ] New logic has a test
- [ ] New or changed environment variables are in `.env.example`, `docker-compose.common.yml` and `docs/configuration.md`
- [ ] Changes users will notice are listed under "Unreleased" in `CHANGELOG.md`
- [ ] User-supplied hosts are dialed through `utils.DialTarget`, and values written to `innerHTML` go through `escapeHTML`
