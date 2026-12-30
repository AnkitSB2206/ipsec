# Rules for Claude in this project

## Before a task
- Read `docs/PROJECT_PLAN.md` and `docs/TASKS.md` before each task.
- Do one task at a time, and stop when it is done.
- No extras I did not ask for. Suggest them briefly instead.

## Git
- Work only on a feature branch. Never commit or push to `main`.
- Never commit `.pcap` files, key files, `.env`, or anything under `data/raw/`.

## Safety
- This repo is public. Never print secrets.
- Never run `sudo` yourself. Tell me the exact command instead.
- Do not touch files outside `~/projects/ipsec`, except your own settings when I ask.

## Talking to me
- Explain things in plain language. I am a beginner.
- End every task with a short report: what changed, commands run, test results,
  open questions.
