---
description: Project map, Single Source of Truth documentation rules, and /grill-me blueprint sync workflow for LogStreamer.
---

# LogStreamer — Agent Guidelines

## 1. Documentation Map (Single Source of Truth)
- **`BLUEPRINT.md`**: Canonical architecture, workspace structure, data models, performance targets, and active **Decision & Revision Log**.
- **`docs/specs/<component>.md`** *(optional, created only when a component spec outgrows `BLUEPRINT.md`)*: Detailed component specifications. When a spec is moved to `docs/specs/`, replace the detailed section in `BLUEPRINT.md` with a brief summary + link—**never duplicate** the same specification in two places.

## 2. Anti-Overlap & Update Discipline
- **Update In-Place:** When architecture, crate boundaries, dependencies, or UX decisions change, edit the affected section directly in `BLUEPRINT.md` (or its `docs/specs/` file) and remove/replace outdated statements. Never append contradictory "new notes" at the bottom while leaving stale specs above.
- **One Fact, One Place:** Keep `AGENTS.md` strictly for agent behavior and doc navigation; keep technical architecture strictly in `BLUEPRINT.md` and `docs/specs/`.

## 3. `/grill-me` Blueprint Sync Rule
Whenever the user invokes `/grill-me`:
1. Conduct the interview one question at a time until all design branches are resolved.
2. Immediately write or update `BLUEPRINT.md` (and `docs/specs/` if applicable) **in-place** with the agreed decisions, ensuring zero overlap or contradiction with existing sections.
3. Add **one concise row** to the **Decision & Revision Log** table at the bottom of `BLUEPRINT.md` summarizing the date, area, and decision/change.

## 4. Rust Coding Standard (`/rust-skills`)
- Whenever writing, reviewing, or refactoring Rust code in this repository, always consult and follow `/home/valdoos/.gemini/config/skills/rust-skills/SKILL.md` (ownership, error handling, async patterns, concurrency, `unsafe` boundaries, and zero-allocation idioms) to maximize performance and minimize errors.
- Always run `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` after code edits.
