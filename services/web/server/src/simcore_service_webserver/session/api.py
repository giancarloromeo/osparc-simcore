"""SESSION public API"""

import aiohttp_session
from aiohttp import web
from aiohttp_session import Session

from ._cookie_storage import StableCreatedSession
from ._password_write_epoch import (
    clear_epoch_cache,
    get_password_write_epoch_or_none,
)

__all__: tuple[str, ...] = (
    "clear_epoch_cache",
    "get_password_write_epoch_or_none",
    "get_session",
    "reissue_session",
)


async def get_session(request: web.Request) -> Session:
    """Returns current session

    - A Session object has a dict-like interface

    Usage
    ```
        from .session.api import get_session

        async def my_handler(request)
            session = await get_session(request)
    ```
    """
    return await aiohttp_session.get_session(request)


async def reissue_session(request: web.Request) -> None:
    """Moves the session's issuance time (`created`) to now

    Callers issuing an identity (login, change-password self-refresh) must reissue:
    the revocation check compares `created` to the last password-write epoch, so a
    freshly-issued identity needs a fresh issuance time. No-op on sessions not
    produced by this plugin's storage (e.g. mocked in tests).
    """
    session = await get_session(request)
    if isinstance(session, StableCreatedSession):
        session.reissue()
