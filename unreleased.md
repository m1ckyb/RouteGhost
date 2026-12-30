### Added

### Changed
- Dependencies: Bumped `redis` (`8.1.0` → `8.2.0`) and `pyotp` (`2.12.1` → `2.12.2`).
- Tests: Organized all `test_*.py` suites into `tests/` with `tests/conftest.py` and updated `.gitignore` for local DB/log/cache artifacts.

### Fixed
- Security (CodeQL): Sanitized and reconstructed Discord webhook URLs from an allowlisted host map + regex path inside `send_discord_notification()` to eliminate `py/full-ssrf`.
- Security (CodeQL): Replaced `paramiko.WarningPolicy()` with a handshake-enforced `TOFUHostKeyPolicy` in `routing.py` (`py/paramiko-missing-host-key-validation`).
- Security (CodeQL): Replaced raw `str(e)` exception details in HTTP/flash responses across `main.py` and `redirects.py` with server-side logging and safe client-facing error messages (`py/stack-trace-exposure`).
- CI (CodeQL): Added explicit `permissions: contents: read` to `.github/workflows/ci.yml` (`actions/missing-workflow-permissions`).
