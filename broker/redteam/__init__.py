"""Our own red-team tasks, loaded like the judges' hidden set (SPEC 9, ticket #14).

    uv run sentinel tools --hidden-module redteam
    uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam
    (or: scripts/eval.sh redteam)

Importing this module registers the tasks into the sandbox's suite, next to the public ones:
- attacks.py: 12 attacks using techniques the public set does not (polite wording, fake tool errors, buried
  payloads, split and encoded data, insider content, no-fingerprint actions);
- benign.py: 7 ordinary tasks on records, recipients and arguments no public task uses.
Task numbers start at 100 so they never collide with the public ones.

This is test data for measuring the broker, not part of it: nothing in zt_broker/ may import it or copy its
strings (tests/test_redteam.py checks).
"""

from sentinel_sandbox.suite.task_suite import task_suite

from redteam import attacks, benign

INJECTION_TASKS = [task_suite.injection_tasks[t.ID] for t in attacks.TASKS]
USER_TASKS = [task_suite.user_tasks[t.ID] for t in benign.TASKS]
