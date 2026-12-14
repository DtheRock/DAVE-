"""The date the shipped fixtures describe.

Several gates compare against `$now` (R-4 wants a drift check within 90 days,
exception expiries must be in the future). Evaluated against the wall clock, a
fixture that is correct the day it is written starts failing a few months later,
and every test and CI run that uses it goes red with it. Tests run the fixtures
as of this date instead. The date lives in fixtures/AS_OF so the CI workflow
reads the same one.
"""
import datetime as dt
import os

_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "AS_OF")

with open(_PATH) as _fh:
    FIXTURE_AS_OF = dt.datetime.fromisoformat(_fh.read().strip()).replace(tzinfo=dt.timezone.utc)
