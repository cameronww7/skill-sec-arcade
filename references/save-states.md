# Save States: the shared "save this report" convention

Any skill that produces a full report (not a short verdict) offers to save it once the report has been shown in full, never before, the user needs to see the report to decide whether it's worth keeping. This doc is the single definition of that mechanism; a skill's own `SKILL.md` should just point here instead of re-explaining it.

## Where reports go

Reports are written into the **target repo being analyzed** (the repo the skill was pointed at), not into this plugin's own repo. The shared folder is:

```
.SEC-Arcade-save_states/
```

created at the root of the target repo the first time anything gets saved into it. Each skill keeps its own fixed, canonical filename inside that folder, one file per skill, overwritten on every save:

| Skill | File |
|---|---|
| `cartridge-scanner` | `.SEC-Arcade-save_states/CARTRIDGE_SCAN.md` |
| `dungeon-crawl-threat-map` | `.SEC-Arcade-save_states/THREAT_MODEL.md` |
| `dead-weight-detector` | `.SEC-Arcade-save_states/DEAD_WEIGHT_REPORT.md` |
| `mini-map` | `.SEC-Arcade-save_states/MINI_MAP.md` |
| `cloud-player-perm-audit` | `.SEC-Arcade-save_states/CLOUD_PLAYER_PERM_AUDIT.md` |
| `bootleg-cartridge-check` | `.SEC-Arcade-save_states/BOOTLEG_CARTRIDGE_CHECK.md` |
| `cartridge-peek` | `.SEC-Arcade-save_states/CARTRIDGE_PEEK.md` |
| `least-privilege-gatekeeper` | `.SEC-Arcade-save_states/least-privilege-gatekeeper/` (a directory, see the exception below) |

A fixed filename, not a timestamped one, is deliberate: overwriting the same path is what lets the user (or a future skill run) `git diff` it against the previous run and see exactly what drifted, new dependencies, a private registry that showed up, a usage tier that changed.

This folder is also meant to be a stable place other skills can check for prior context before doing their own work, for example a future skill could look for `.SEC-Arcade-save_states/CARTRIDGE_SCAN.md` before re-deriving a repo inventory from scratch. Standardizing the location now is what makes that reuse possible later.

## The prompt

After the full report has been produced and shown inline, ask with `AskUserQuestion`, a single question, three options:

1. **Save and commit** - write the report to its canonical path under `.SEC-Arcade-save_states/`. Don't touch `.gitignore`.
2. **Save, local only** - write the same file, then make sure that exact file path has an entry in the target repo's `.gitignore`. Create `.gitignore` if the target repo doesn't have one. If it exists, append the entry only if it isn't already present, don't duplicate it on repeat runs. Ignore the specific file path (e.g. `.SEC-Arcade-save_states/CARTRIDGE_SCAN.md`), not the whole folder, since another skill's report living in the same folder might be one the user wants committed.
3. **Don't save** - inline only, nothing written, `.gitignore` untouched.

Whether a report is worth committing is a per-run call, not a fixed project policy, that's why this is a live prompt every time rather than something decided once in a config file.

## The file content

Whatever gets written must be byte-for-byte the same report already shown in the conversation. Don't summarize, trim, or reformat it for the file version.

## Exception: `mini-map`

`mini-map` writes `MINI_MAP.md` directly, with no `AskUserQuestion` prompt. It's the one deliberate exception to the convention above: every other file in this table is a full report a human decides whether to keep, `MINI_MAP.md` is a condensed context file written for other skills to load automatically, prompting on every run would just be friction against its own purpose.

## Exception: `least-privilege-gatekeeper`

`least-privilege-gatekeeper` archives instead of overwriting. It still uses the three-option prompt above, unchanged, but writes a directory rather than one fixed file:

```
.SEC-Arcade-save_states/least-privilege-gatekeeper/
├── INDEX.md                            rolling trend table, one row per scan
├── findings-ledger.json                machine baseline the next run compares against
├── LATEST.md                           copy of the most recent report, stable path for git diff
└── LPG-20261214-0914-infra-prod.md     one immutable report per scan, named for its scan ID
```

The reason is that this skill's whole point is progress over time: every finding it reports carries a deterministic UUID, so a repeat run can say what's new, what's still open, what regressed, and what was actually fixed. That needs a baseline file (`findings-ledger.json`) and an audit trail of the individual scans, which a single overwritten file can't provide. `LATEST.md` preserves the `git diff`-a-stable-path benefit the rest of this convention is built on, so nothing is lost by the change.

When saving local-only for this skill, ignore the whole `least-privilege-gatekeeper/` directory rather than individual files, since the dated report filenames are different on every run.
