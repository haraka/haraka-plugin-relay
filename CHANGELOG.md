# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/).

### Unreleased

- feat(force_routing): answer the route hook

### [2.0.0] - 2026-12-06

- change: convert to ESM, require Node 24+
- change: exports map; no deep imports
- feat: .d.ts generated from JSDoc
- fix(acl): bare IPv6 entry is a /128, not a /32
- change(acl): drop entries with an invalid prefix
- fix(acl): a /0 entry matches every address
- fix(dest_domains): accept our own Postmaster
- fix: domain keys ignore case and IDN form

### [1.0.3] - 2026-11-21

- fix(dest_domains): check every recipient (#6)
- fix: guard `JSON.parse` in dest_domains and force_routing
- deps: bump versions
- test: refactored against test-fixtures 1.7.0

### [1.0.2] - 2026-05-15

- feat: allow comments in relay_acl_allow
- deps(all): bump versions
- test: runner is now node:test
- test: fix for testing registered hooks
- test: remove done callbacks in async tests #3

### [1.0.1] - 2025-01-26

- style: move prettier config into package.json

### [1.0.0] - 2025-01-09

- imported from haraka/Haraka

[1.0.0]: https://github.com/haraka/haraka-plugin-relay/releases/tag/v1.0.0
[1.0.1]: https://github.com/haraka/haraka-plugin-relay/releases/tag/v1.0.1
[1.0.2]: https://github.com/haraka/haraka-plugin-relay/releases/tag/v1.0.2
[1.0.3]: https://github.com/haraka/haraka-plugin-relay/releases/tag/v1.0.3
[2.0.0]: https://github.com/haraka/haraka-plugin-relay/releases/tag/v2.0.0
