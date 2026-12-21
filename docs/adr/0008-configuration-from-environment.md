# 8. Configuration from the environment and a registrations file, checked at startup

Status: accepted, 2026-12-22

## Context

The apps need a few scalar settings (issuer, URLs, key, port) and lists of registrations (clients, target or trusted domains) with nested structure.

## Decision

- Scalar settings come from environment variables, read with ciris (`ServerSettings.fromEnv`). Secrets (`SIGNING_KEY`) are redacted in errors.
- Registrations come from one JSON file named by `REGISTRATIONS_FILE`, read into wire types (`*Settings`) and converted into domain values with the domain's own checks.
- Every problem is collected and reported in one log line, and the process exits with status 1 before listening (`ServerLauncher`). Nothing is checked lazily on the first request.

## Consequences

- A bad deployment fails at once, with every error named.
- Changing a registration means a restart until a database adapter replaces the file.
