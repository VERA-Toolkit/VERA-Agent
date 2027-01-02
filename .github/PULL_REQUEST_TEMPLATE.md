<!-- Use an English Conventional Commits title and write the PR in English.
     Explain the problem and intended outcome first. Do not publish private coordination,
     credentials, or unrelated logs. Remove guidance comments from the submitted PR as appropriate. -->

## Purpose and task basis

<!-- What problem does this change solve, and what outcome is intended?
     Link an agreed public issue when one exists; a substantive PR needs an agreed task basis,
     but a newly created public issue is not required solely to fill this section.
     Externally proposed features, behavior changes, and breaking changes require prior issue discussion.
     Typographical fixes, broken links, and small documentation corrections may go directly to a PR. -->

## Changes

<!-- Summarize the actual changes, important non-goals, and relevant documentation updates.
     For a public interface change, include its purpose, a usage example, key constraints,
     errors, compatibility impact, and applicable tests. -->

## Validation

<!-- Record the exact commands actually run and their results, plus the candidate and version tested.
     List any checks not run and why. Identify real integrations versus mocks.
     Test files, compilation alone, or a previous candidate's results do not establish current behavior.
     For documentation-only changes, describe the checks actually performed instead of inventing product tests. -->

- Commands run:
- Results:
- Not run and why:

## Compatibility

<!-- Describe public-interface, wire-format, persistence, configuration, and dependency impact,
     or explicitly state that none is expected. Add migration or rollback details only when applicable. -->

## Risks and limitations

<!-- Explain practical risks, limitations, and unresolved matters.
     State whether the change touches any independent-review trigger:
     - Public interfaces, wire formats, persistence, or compatibility behavior.
     - Permissions, credentials, budgets, or security controls.
     - Concurrency, recovery, deduplication, or data migration.
     - Cross-repository dependencies or critical execution paths.
     For an applicable trigger, identify the non-author human or independent agent review of the latest candidate.
     For low-risk changes, briefly explain the classification instead of filling an irrelevant review matrix.
     Add migration or rollback details when the change actually needs them. -->

## Independent review and two-axis record

<!-- Review standards compliance and requirement compliance separately;
     success on one axis does not cancel findings on the other.
     A non-author human or independent agent review is required for risk-triggered changes.
     Author self-review is not independent review, and local gate success is not review.
     Before merging, either both reports below are complete and PASS, or the exception record is complete.
     Missing either blocks the merge. -->

- [ ] Standards axis report: <path or link> — verdict (blocking / suggestion counts; PASS / FAIL)
- [ ] Spec axis report: <path or link> — verdict (blocking / suggestion counts; PASS / FAIL)
- [ ] Exception record (docs-only, mechanical, or urgent hotfix only): reason —; approver (a maintainer) —; recorded at (PR comment link) —; for a hotfix, add the deadline to complete the missing review —

## AI contribution disclosure

- [ ] This PR contains AI-generated content (if not, skip the remaining items in this section)
- AI tool and model:
- AI contribution scope (drafting / review / tests / translation / other):
- [ ] The contributor has understood every change line by line and is responsible for correctness, including AI-generated parts

---

> Avoid AI repair-loop fingerprints: do not leave meaningless commit sequences from repeated automated AI fixes in the same PR; squash or clean up the commit history before review.
