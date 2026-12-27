import sys

import pytest


@pytest.fixture(autouse=True)
def _default_admin_user(request):
    main = sys.modules.get("backend.app.main")
    if main is None or request.node.get_closest_marker("real_auth"):
        yield
        return
    from auth.deps import get_current_user
    from auth.users import User

    main.app.dependency_overrides[get_current_user] = lambda: User("test-admin", "admin", "x")
    yield
    main.app.dependency_overrides.pop(get_current_user, None)