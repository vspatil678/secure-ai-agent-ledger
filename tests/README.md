# Root tests and manual entry point

[conftest.py](conftest.py) contains root-test configuration.
[test_agent.py](test_agent.py) is a manual graph invocation entry point rather
than a normal `test_` function. It can call the configured real model and does
not go through the normal API login and request flow. Use approved test data
and services if running it.

The principal automated backend suite is in
[../backend/tests/](../backend/tests/README.md).
