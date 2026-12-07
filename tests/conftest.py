"""Test-wide setup: the broker's audit log goes to a temp directory, never into the repo.

Set in pytest_configure, before collection: importing zt_broker.hooks builds the broker, which opens the log.
"""

import os
import tempfile


def pytest_configure(config):
    os.environ["AUDIT_DIR"] = tempfile.mkdtemp(prefix="zt-audit-")
