# Command map

Shield was simplified from 40 commands to 15. The deeper design documents
(`RUNBOOKS`, `TESTING`, `SECURITY`, `THREAT_MATRIX`, `DEPLOYMENT`, `ARCHITECTURE`,
`COMPLETION_MATRIX`) were written against the old surface; the detection and
enforcement pipeline they describe is unchanged, but where they name a command,
use this table.

| Old command | Now |
|---|---|
| `health`, `metrics` | `/shield test` (checks + sample alert), `/shield status` |
| `enable`, `disable`, `pause`, `resume` | `/shield on`, `/shield off` |
| `lockdown`, `unlockdown` | `/shield panic`, `/shield calm` |
| `whitelist add/remove/list` | `/shield trust`, `/shield untrust`, list in `/shield status` |
| `thresholds …`, `policy …` | `/shield sensitivity strict\|normal\|relaxed` |
| `logs set`, `alerts set` | `/shield setup` (log channel) |
| `backup`, `restore` | automatic snapshots; `/shield restore` |
| `incidents`, `explain` | `/shield incidents` |
| `rollback`, `release` | `/shield release` (or the **Release** button on the alert) |

Each remaining command is owner-only. Detection (rate windows, attribution,
trust, cooldowns), enforcement planning and the audit trail work exactly as the
architecture document describes; only the way you drive them changed.
