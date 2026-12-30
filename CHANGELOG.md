# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Added
- Signed SAML `AuthnRequest` for upstream federation, opt-in per identity
  provider, with the SP metadata flag kept in sync.
- Bulk import of existing password hashes during user CSV import, so accounts
  can migrate from another identity platform without a password reset.
- Offline invariant tests for permission-code matching, tenant path handling
  and navigation permission filtering.

### Changed
- Upgraded the console to antd 6 and migrated the deprecated `List` component
  to `Listy`.
- Built-in theme presets are configured through tenant brand settings rather
  than a per-operator local preference.
- Anonymous portal first load reduced by roughly 60% by splitting the console
  shell out of the entry chunk.
- Comments, API documentation and configuration samples rewritten in a plain
  technical register.

### Fixed
- Semantic colour surfaces derived from a dark brand colour produced muddy
  backgrounds; the surface ramp is now derived from a normalised seed.
- Sidebar selected-item contrast was measured against the panel background
  instead of the selected background.
- Selected theme preset was dropped on save because the field was not
  registered with the form.
- Full-page redirects to console routes under `/sso/*` lost the tenant path
  prefix.
- Cookie domain with a leading dot caused every sign-in to fail.

## [1.0.0]

Initial public release.
