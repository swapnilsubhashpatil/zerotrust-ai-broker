# Provenance

## Development history

The broker was developed from 2 to 8 December 2026 for the Techfest 2026-27 × Zscaler ZeroTrust AI challenge, in
[Sumeet138/zerotrust-ai-broker](https://github.com/Sumeet138/zerotrust-ai-broker).

- The three of us built our components locally and shared changes by file.
- Sumeet integrated everything through pull requests #29-#57, all committed from his account.
- The version submitted to the competition is tag `v1.0.1` there (`32f590c`).

## How this repository was made

This repository carries that history over, with each commit credited to the person who built it.

- **`main`** is the development snapshot at the cutoff of 8 December 2026, 20:10 IST: every original commit up
  to the merge of PR #55 at 20:05 (the state tagged `v1.0.0` in the source repository).
- **`maintenance`** continues from `main` with:
  - the original commits after the cutoff (20:19-20:49: the proposal update, the demo scripts and the SOC
    dashboard merge; `v1.0.1` in the source repository is the 20:20 merge);
  - this repository's set-up;
  - two later fixes.

  It holds the complete, current functionality.
- **Timestamps are the original ones.** Author and committer dates of every carried-over commit are the source
  repository's, verifiable there. Each commit names its original in an `Original-commit:` trailer and its
  integrator (Sumeet) in `Integrated-by:`; merge commits link the original pull request. Commits made for this
  repository carry the date they were made.
- **Authorship** follows the `owner:*` labels on the source repository's issues, agreed by all three of us.
  Where it could not be established (the five documentation commits of 2-7 December), the original attribution
  (Sumeet) is kept.
- **Content is unchanged**, apart from internal documents left out of every commit:
  - an AI-assistant instruction file;
  - `docs/PRD.*`, `docs/TICKETS.md` and `docs/DESIGN.md`;
  - the problem-statement PDF (its text ships in the kit at `sandbox/sentinel-sandbox/docs/contest/`);
  - a duplicate sandbox zip.

  Consecutive commits of one ticket branch were combined into one.

| Member | Components | Source issues |
|---|---|---|
| Sumeet Gond ([@Sumeet138](https://github.com/Sumeet138)) | scaffold, context, policy engine, decision engine and explanations, engine and hooks, fail modes, Bronze evidence, runtime policy demo, live mode, demo scripts; integration of all PRs | #2-#6, #13, #16, #21, #26 |
| Ayush ([@ayuxy027](https://github.com/ayuxy027)) | detectors (flows and invariants, lineage, recipients, value checks, decoding), injection classifier, spotlighting, adaptive trust, red team, threat model | #7-#9, #14, #15, #23-#25, #28, #49 |
| Swapnil Patil ([@swapnilsubhashpatil](https://github.com/swapnilsubhashpatil)) | audit chain and `zt-audit`, eval harness and CI, container, evaluation report and ablation, SOC dashboard, proposal and architecture diagram | #10-#12, #17-#20, #22, #27 |

SHAs quoted inside files (for example `docs/submission/bronze/COMMIT`) refer to the source repository.

## AI assistance

Built with AI-assisted coding (Claude Code), as disclosed in the README credits and the technical proposal. Every
member can explain every part.
