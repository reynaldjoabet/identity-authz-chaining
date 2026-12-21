# 11. `private[pkg]` per module; the root package rename is pending

Status: accepted, 2026-12-22

## Context

After the module split, many members were `private[identitychaining]`, visible to every module, because Scala's `private` follows packages, not modules.

## Decision

Each module has its own package, and members are narrowed to it (`private[core]`, `private[client]`, `private[keys]`). Members that another module needs stay `private[identitychaining]` (`readJson`, `makerConfig`, `SigningKey.signer`). The root package `identitychaining` will be renamed in one change later; until then it stays.

## Consequences

- Most internals are hidden from other modules.
- The few `private[identitychaining]` members are an explicit list to review at the rename.
