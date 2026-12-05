## What and why

<!-- What does this change and which problem does it solve? Link the issue: Closes #… -->

## How was it tested?

<!-- Tests added/updated, manual run against Netventory, devices or networks used. -->

## Checklist

- [ ] `go vet ./...`, `go test -race ./...` and `golangci-lint` pass
- [ ] Tests added or updated for changed logic
- [ ] Collectors stay read-only and rate-limited
- [ ] Protocol changes are matched in Netventory (if any)
- [ ] README / CHANGELOG updated where relevant
