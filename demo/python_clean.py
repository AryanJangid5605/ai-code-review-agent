"""Clean control fixture for the Python review."""

import os


def read_setting():
    return os.environ.get("DEMO_SETTING")
