"""Session identity policy with password-write session revocation

Wraps `aiohttp_security`'s session identity policy: a session issued before the
user's last password write (change-password / reset completion) no longer
identifies anyone. Every surface that resolves identity through this policy —
web-server REST, forwardAuth (including standalone wb-auth), the socket.io
handshake — starts rejecting those cookies, closing the stateless-cookie replay
window of SEC-WS-56 without an external session store.
"""

import logging
from datetime import UTC, datetime

from aiohttp import web
from aiohttp_security.session_identity import SessionIdentityPolicy as _AiohttpSessionIdentityPolicy
from sqlalchemy.exc import SQLAlchemyError

from ..session.api import get_password_write_epoch_or_none, get_session
from ._identity_web import IdentityStr

_logger = logging.getLogger(__name__)

__all__: tuple[str, ...] = ("SessionIdentityPolicy",)


class SessionIdentityPolicy(_AiohttpSessionIdentityPolicy):
    async def identify(self, request: web.Request) -> IdentityStr | None:
        email: IdentityStr | None = await super().identify(request)
        if email is None:
            return None

        try:
            epoch = await get_password_write_epoch_or_none(request.app, email=email)
        except SQLAlchemyError:
            # fail open: revocation is security-hardening, a DB error here must not
            # deny service to every authenticated request
            _logger.warning(
                "password-write epoch unavailable for %s: keeping session, revocation check skipped",
                _mask_email(email),
                exc_info=True,
            )
            return email

        if epoch is not None:
            session = await get_session(request)  # same object the base already loaded
            # the cookie records creation at whole-second precision: a session issued
            # in the SAME second as the password write cannot be placed relative to it,
            # so it is kept (the epoch is truncated to the second). Worst-case extra
            # lifetime is <1s, on top of the epoch-cache TTL window.
            issued_at = datetime.fromtimestamp(session.created, tz=UTC)
            revoked_from = epoch.replace(microsecond=0)
            if issued_at < revoked_from:
                _logger.info(
                    "session for %s issued at %s predates last password write (%s): revoked",
                    _mask_email(email),
                    issued_at.isoformat(),
                    epoch.isoformat(),
                )
                return None

        return email


def _mask_email(email: str) -> str:
    name, _, domain = email.partition("@")
    return f"{name[:1]}***@{domain}" if domain else "***"
