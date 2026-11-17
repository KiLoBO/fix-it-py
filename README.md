# fix-it-py

A python program written with pyside6 for resolving ACAS findings. CLI first, UI later.

Intention is to use ACAS exports.

# TODO/IDEAS
- [ ] Emphasize VPN IP ranges
- [ ] Need to see if there is a better way of identifying each Rule/ACAS finding. ACAS plugin IDs may change periodically. Could use vuln-id, maybe the STIG ID (WN10-CC-000180)
- [x] verify ACAS export fields
- [x] allow include directive in rule files
- [ ] Modify in usre HKCU/HKLM scripts to accept args and report back

# Project cleanup
- `uv run poe sort` sort imports
- `uv run poe format` ruff auto format
- `uv run poe lint` ruff linting
- `uv run poe tidy` run sort then format

# Rule Configuration
Rules are written in KDL documents. See `src/fix_it_py/rules/` for examples.

Current fix options are only `registry` or `command`. Any HKCU changes will be applied to all user hives in `HKU:\`. 

Includes are allowed. Relative paths are resolved against the directory of the file that contains the `include`. Absolute paths are also accepted.