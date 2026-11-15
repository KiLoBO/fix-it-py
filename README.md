# fix-it-py

A python program written with pyside6 for resolving ACAS findings. CLI first, UI later.

Intention is to use ACAS exports.

# TODO/IDEAS
- [ ] Emphasize VPN IP ranges
- [ ] Need to see if there is a better way of identifying each Rule/ACAS finding. ACAS plugin IDs may change periodically. Could use vuln-id, maybe the STIG ID (WN10-CC-000180)
- [ ] verify ACAS export fields

# Project cleanup
- `uv run poe sort` sort imports
- `uv run poe format` ruff auto format
- `uv run poe lint` ruff linting
- `uv run poe tidy` run sort then format
