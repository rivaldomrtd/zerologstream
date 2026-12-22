---
description: Enforce automatic BLUEPRINT.md synchronization and anti-overlap documentation updates whenever /grill-me is used.
---

# Blueprint Sync Rule (`/grill-me`)

1. Every `/grill-me` session in this workspace MUST conclude by persisting the agreed decisions into `BLUEPRINT.md` (or `docs/specs/<component>.md` if a component has been split out).
2. Always **update in-place**: overwrite or refactor outdated sections rather than appending duplicate/conflicting sections.
3. If a section in `BLUEPRINT.md` becomes too large and is extracted to `docs/specs/<component>.md`, leave only a 2–3 line summary and a markdown link in `BLUEPRINT.md`.
4. Record every architectural decision or overhaul (*perombakan*) as a single concise row in the `Decision & Revision Log` table at the end of `BLUEPRINT.md`.
