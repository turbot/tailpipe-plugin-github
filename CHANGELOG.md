## [0.6.1] - 2026-12-22

- A line in a GitHub audit log with no usable `@timestamp` no longer crashes collection for the `github_audit_log` table. It is counted as a row error and collection carries on. (#56)

## [0.6.0] - 2026-12-15

### Security

- Updates eight Go libraries, including grpc, go-git and pgx, to versions that fix known security issues. (#45)

### Improvements

- Linux binaries are now statically linked, so the plugin runs on any Linux whatever its glibc, including Rocky Linux 8 and Amazon Linux 2023. (#50)

## v0.5.1 [2025-09-23]

_Bug fixes_

- Fixed the folder names for GitHub security log table queries. ([#36](https://github.com/turbot/tailpipe-plugin-github/pull/36)) ([#37](https://github.com/turbot/tailpipe-plugin-github/pull/37))

## v0.5.0 [2025-08-06]

_What's new?_

- New tables added
  - [github_security_log](https://hub.tailpipe.io/plugins/turbot/github/tables/github_security_log)

## v0.4.1 [2025-07-28]

_Dependencies_

- Recompiled plugin with [tailpipe-plugin-sdk v0.9.2](https://github.com/turbot/tailpipe-plugin-sdk/blob/develop/CHANGELOG.md#v092-2025-07-24) that fixes incorrect data ranges for zero‑granularity collections and prevents crashes in certain collection states. ([#32](https://github.com/turbot/tailpipe-plugin-github/pull/32))

## v0.4.0 [2025-07-02]

_Dependencies_

- Recompiled plugin with [tailpipe-plugin-sdk v0.9.1](https://github.com/turbot/tailpipe-plugin-sdk/blob/develop/CHANGELOG.md#v091-2025-07-02) to support the `--to` flag, directional time-based collection, improved tracking of collected data and fixed collection state issues. ([#29](https://github.com/turbot/tailpipe-plugin-github/pull/29))

## v0.3.1 [2025-06-04]

- Recompiled plugin with [tailpipe-plugin-sdk v0.7.1](https://github.com/turbot/tailpipe-plugin-sdk/blob/develop/CHANGELOG.md#v071-2025-06-04) that fixes an issue affecting collections using a file source. ([#25](https://github.com/turbot/tailpipe-plugin-github/pull/25))

## v0.3.0 [2025-06-03]

_Dependencies_

- Recompiled plugin with [tailpipe-plugin-sdk v0.7.0](https://github.com/turbot/tailpipe-plugin-sdk/blob/develop/CHANGELOG.md#v070-2025-06-03) that improves how collection end times are tracked, helping make future collections more accurate and reliable. ([#24](https://github.com/turbot/tailpipe-plugin-github/pull/24))

## v0.2.1 [2025-03-25]

_Enhancements_

- Updated the plugin doc to include the GitHub Audit Log Mitre dashboard image. ([#17](https://github.com/turbot/tailpipe-plugin-github/pull/17))

## v0.2.0 [2025-03-03]

_Enhancements_

- Standardized all example query titles to use `Title Case` for consistency. ([#13](https://github.com/turbot/tailpipe-plugin-github/pull/13))
- Added `folder` front matter to all queries for improved organization and discoverability in the Hub. ([#13](https://github.com/turbot/tailpipe-plugin-github/pull/13))

## v0.1.0 [2025-02-11]

_What's new?_

- New tables added
  - [github_audit_log](https://hub.tailpipe.io/plugins/turbot/github/tables/github_audit_log)
