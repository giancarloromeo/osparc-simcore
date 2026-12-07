"""Password-write epoch used to evict sessions issued before a password write

The epoch is `users_secrets.modified`: it moves on every user-initiated password
write (change-password, reset completion) and is pinned on the transparent
login-time rehash. A session whose cookie was issued before the epoch (the cookie's
encrypted `created` field, not forgeable without the session secret) must no longer
authenticate — see SEC-WS-56.

Reads are cached per process for `_EPOCH_CACHE_TTL_SECONDS`, so a password write
takes effect on every worker within that window. Database errors propagate: the
caller (the session identity policy) decides to fail open, since a transient DB
hiccup must not deny every authenticated request.
"""

import logging
from datetime import datetime
from typing import Final, cast

from aiocache import SimpleMemoryCache  # type: ignore[import-untyped]
from aiohttp import web
from models_library.emails import LowerCaseEmailStr
from servicelib.aiohttp.db_asyncpg_engine import DB_ASYNC_ENGINE_APPKEY
from simcore_postgres_database.utils_users import UsersRepo

from ..db.plugin import get_asyncpg_engine

_logger = logging.getLogger(__name__)

_epoch_cache = SimpleMemoryCache()
_MISS: Final = object()

# bounds cross-worker eviction latency after a password write; a revocation
# window smaller than this cannot be enforced anyway, and lower values multiply
# the per-request DB reads
# NOTE: aiocache treats ttl=0 as 'never expires', so keep this positive
_EPOCH_CACHE_TTL_SECONDS: Final = 30


def _cache_key(email: LowerCaseEmailStr) -> str:
    return f"password_write_epoch:{email}"


async def _fetch_epoch(app: web.Application, email: LowerCaseEmailStr) -> datetime | None:
    return await UsersRepo(get_asyncpg_engine(app)).get_password_write_epoch_or_none(email=email)


async def get_password_write_epoch_or_none(app: web.Application, *, email: LowerCaseEmailStr) -> datetime | None:
    """Timestamp of `email`'s last user-initiated password write (None: never)

    Cached per process; cache faults degrade to a direct read, database errors
    propagate to the caller. An app without a configured engine (e.g. isolated
    test apps that mock the database setup) has no epoch to check against: None.
    """
    if DB_ASYNC_ENGINE_APPKEY not in app:
        return None

    key = _cache_key(email)

    try:
        cached = await _epoch_cache.get(key, default=_MISS)
    except Exception:  # pylint: disable=broad-exception-caught
        # no typed failure surface on cache backends; a cache fault must not
        # break identification, it degrades to the direct read below
        cached = _MISS

    if cached is not _MISS:
        return cast("datetime | None", cached)

    epoch = await _fetch_epoch(app, email)

    try:
        await _epoch_cache.set(key, epoch, ttl=_EPOCH_CACHE_TTL_SECONDS)
    except Exception:  # pylint: disable=broad-exception-caught
        _logger.warning("could not cache password-write epoch for %s", _mask_email(email), exc_info=True)

    return epoch


async def clear_epoch_cache() -> None:
    """Drops every cached epoch (tests, or after an out-of-band password write)"""
    await _epoch_cache.clear()


def _mask_email(email: str) -> str:
    name, _, domain = email.partition("@")
    return f"{name[:1]}***@{domain}" if domain else "***"
