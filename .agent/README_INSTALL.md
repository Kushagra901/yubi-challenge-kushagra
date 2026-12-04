# AegisTrace skill pack for Google Antigravity

Contents: 11 specialist skills + 1 orchestrator, 1 always-on rule, 1 workflow (`/build-aegistrace`).

## Install (per project, recommended)
1. Create an empty project folder, e.g. `yubi-challenge-<yourname>`, and `git init` inside it.
2. Copy the `.agent` folder from this pack into the project root.
   Result: `.agent/skills/aegis-*/SKILL.md`, `.agent/rules/aegis-guardrails.md`, `.agent/workflows/build-aegistrace.md`.
3. Open that folder in Antigravity (File > Open Folder).
4. In the agent panel type: `/build-aegistrace`
   (If the slash command is not listed, type: "Use the aegis-orchestrator skill to build the AegisTrace project and follow its phases.")

## Fallback paths
- If skills are not detected, also copy `.agent/skills` to `.agents/skills` (used by the Antigravity CLI), or to the global folder `~/.gemini/antigravity/skills/`.
- If the workflow or rule is not picked up, add them through the Antigravity customization panel by pasting the file contents.

## Resume
Close and reopen any time. Run `/build-aegistrace` again: it reads BUILD_STATUS.md and continues.

## Requirements on your machine (all free)
Python 3.12 (optional locally), Git, Docker Desktop or Podman, a GitHub account. Docker is needed because the challenge mandates a container build.
