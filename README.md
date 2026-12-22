# fix-it-py

A python program written with pyside6 for resolving ACAS findings. CLI first, UI later.

Intention is to use ACAS exports.

# TODO/IDEAS
- [ ] Emphasize VPN IP ranges
- [ ] Parallel execution
- [ ] Remediation audit log / exports + retry list
- [ ] Remote command runner (for the CMD fixes)
- [ ] More filters for the `fix` option
- [x] Multi registry fix for single STIG control
- [ ] Registry key removal/value deletion
- [ ] *maybe* make changes in unloaded hives
- [x] Use STIG ID as primary rule identifier (with `references.plugin_id` fallback)
- [x] verify ACAS export fields
- [x] allow include directive in rule files
- [x] Modify in use HKCU/HKLM scripts to accept args and report back
- [x] Add module to parse acas export and create template KDL rules. User fills fixes.

# Project cleanup
- `uv run poe sort` sort imports
- `uv run poe format` ruff auto format
- `uv run poe lint` ruff linting
- `uv run poe tidy` run sort then format

# Rule Configuration
Rules are written in KDL documents. See `src/fix_it_py/rules/` for examples.

Current fix options are `registry` (one or more `registry { ... }` blocks per rule) or `command`. Any HKCU changes will be applied to all user hives in `HKU:\`. 

Includes are allowed. Relative paths are resolved against the directory of the file that contains the `include`. Absolute paths are also accepted.

### Automatic Rule scaffolding
There is a builting operation to scaffold rules. Output data will look like:
```kdl
rules {
    rule id="WN11-00-000020" {
        name "Secure Boot must be enabled on Windows 11 systems"
        severity "high"

        fix {
            risk "low"
            registry {
                hive ""
                path #""#
                value_name ""
                value 
                value_type ""
            }
        }

        references {
            plugin_id 1043792
            stig "Microsoft Windows 11"
            stig_rule "SV-253257r1210281_rule"
        }

        notes ""
    }
}
```

**Basic Usage**
```powershell
# Check unwritten counts across all STIGs in your export:
uv run fix-it-cli scaffold "C:\AdminTools\acas_export.csv" --list-stigs

# Dump templates to STDOUT:
uv run fix-it-cli scaffold "C:\AdminTools\acas_export.csv"

# Append new templated rules into ie11.kdl:
uv run fix-it-cli scaffold "C:\AdminTools\acas_export.csv" --stig-name IE_11_STIG --out src\fix_it_py\rules\ie11.kdl --append

# Overwrite data in win11.kdl:
uv run fix-it-cli scaffold "C:\AdminTools\acas_export.csv" --stig-name Microsoft_Windows_11_STIG --out src\fix_it_py\rules\win11.kdl --force
```