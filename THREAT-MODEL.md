# Threat model

This plugin reads GitHub audit and security logs that an operator has exported to files, and turns each line into a row in the operator's Tailpipe database. It holds no GitHub credential and makes no network call of its own. This file names what is worth protecting, where untrusted input enters, and the control that holds each boundary.

## Assets

| Asset | Why it matters |
|---|---|
| The operator's GitHub audit and security log data, and the Tailpipe database it lands in | It records who did what in the operator's GitHub organization, with actor IPs, user names and hashed token ids. Its integrity and confidentiality are the operator's. |
| The GHCR package and the GitHub Releases that carry the plugin binaries | Operators install and run these on their own machines, so a tampered build runs with the operator's rights. |
| The release keys (the release App's private key, the web-builds App's private key and the Shipyard tokens) | They can tag, release and publish. Only the Shipyard release workflow is given them; the events that reach it are in the release keys row below. |

## Entry points

| Entry point | Who can reach it | Trust | Control |
|---|---|---|---|
| Exported JSON-lines files, read by the SDK's artifact source and mapped by `tables/audit_log` and `tables/security_log` | Whoever wrote the files the operator points a collection at, which may include a person who can write to a log bucket or folder | **Untrusted data.** A line may be malformed, truncated, escaped twice, or hold fields of the wrong type or none of the fields we expect. It must never crash the plugin or steer it. | One line is one row. The mappers only unmarshal JSON into a `map[string]any` and copy a field when it has the expected type, so a wrong-typed field is dropped, not guessed at. A line that is not JSON becomes a row error (`invalid json string`), which the SDK counts and skips. In `audit_log`, a line with no usable `@timestamp` is a row error in `EnrichRow`, not a nil dereference (`tables/audit_log/audit_log_table_test.go`); `security_log` skips a nil timestamp instead of dereferencing it. The plugin never executes, evaluates or shells out with a field's value, opens a path or URL from a line, or builds a query from one. |
| The go-plugin gRPC channel | The parent `tailpipe` process only. The plugin is started by it and talks over a local socket the plugin opens when the host starts it. | Trusted caller, same user, same machine. | The plugin makes its own socket for go-plugin and exposes no other network listener, except that setting `TAILPIPE_PPROF` in its environment starts the SDK's pprof server on `localhost` (a debug aid, off by default). The SDK's `plugin.Serve` starts the server and recovers a panic at startup. Anything that can already call this channel can run code as the operator, so the plugin adds no check of its own. |
| The `metadata` argument | Whoever runs the binary by hand, as the `Makefile` install target does | Trusted, local. | It prints the plugin's metadata and exits. It reads no input. |

The plugin has no configuration that holds a secret: `GitHubConnection` is empty and `Validate` accepts it. If a connection with a credential is added later, this file must be updated to name the credential and where it is kept.

## CI and release boundaries

| Boundary | Control |
|---|---|
| A pull request runs untrusted code | `test-pr.yml` runs on `pull_request` with `permissions: contents: read`, checks out with `persist-credentials: false`, and receives no secret. Every third-party action is pinned to a commit. |
| A pull request reaches the shared Shipyard workflows | `shipyard-pr.yml` runs on `pull_request_target` and on `issue_comment` commands, with write permissions (`pull-requests`, `issues`, `statuses`, `actions`, `id-token`), and passes no secret. It calls the shared `turbot/shipyard-workflows` PR workflow. This repo's file checks out and runs no pull request code; what the shared workflow does is reviewed in `turbot/shipyard-workflows`. It is pinned to the tag `@v0`. |
| A tag publishes a build | `registry-publish.yml` runs on a `v*` tag push, which only the hub's release App makes. It has `packages: write` and `contents: read`, passes no secret, and calls the shared publish workflow pinned to a commit of `turbot/steampipe-workflows`. The build uses cgo off and the Go version `go.mod` pins, so the Linux binaries are static. |
| A release candidate is tested before it ships | `test-candidate.yml` is started by the release router with the release branch's commit. It has `contents: read`, no secret and no environment, and publishes nothing. It fails the release when a Linux binary is not static, or built with a Go other than the pin, or the pin is not the newest patch of its line (`.github/scripts/`). |
| The release keys | `shipyard-release.yml` passes `RELEASE_APP_PRIVATE_KEY`, `WEB_BUILDS_APP_PRIVATE_KEY` and the Shipyard tokens to `turbot/shipyard-workflows` (`@v0`) on pushes to `main` and `main-*`, tags, manual dispatch, and on `pull_request` and `pull_request_review` events for `main` and `main-*`. For a push or dispatch its `if` ignores a bot actor other than the two release Apps and `github-actions[bot]`. On `pull_request`, GitHub gives a fork's pull request no secret, and a same-repo pull request needs write access to this repo. The keys' protection past that point is the shared workflow's, reviewed in `turbot/shipyard-workflows`. |

## Dependencies

The plugin builds on `tailpipe-plugin-sdk` and its transitive modules. `go.mod` and `go.sum` pin their versions, and a release is built with the newest patch of the pinned Go line.

## Keeping this current

Update this file in the same change when a source, a table, a credential, a network call or a workflow permission is added or widened. A new input that is not an exported JSON-lines file belongs in the entry points table with its control.
