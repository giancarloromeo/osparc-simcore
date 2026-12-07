"""
Extends aiohttp_session.cookie_storage

"""

import logging
import time
from typing import Any

import aiohttp_session
from aiohttp import web
from aiohttp_session.cookie_storage import EncryptedCookieStorage
from cryptography.fernet import InvalidToken

from .errors import SessionValueError

_logger = logging.getLogger(__name__)


class StableCreatedSession(aiohttp_session.Session):
    """Session whose `created` time moves only when an identity is issued

    `aiohttp_session.Session` moves `created` to now on every item write (its
    `__setitem__`/`__delitem__`). Session revocation (SEC-WS-56) reads `created` as
    the issuance time of the cookie and rejects one issued before the user's last
    password write, so an incidental write on an anonymous route (e.g. storing a
    captcha) would forward-date a revoked cookie past the epoch and re-activate it.
    Here writes never move `created`; identity issuance moves it explicitly, see
    `reissue()`.
    """

    def __setitem__(self, key: str, value: Any) -> None:
        self._mapping[key] = value
        self._changed = True

    def __delitem__(self, key: str) -> None:
        del self._mapping[key]
        self._changed = True

    def reissue(self) -> None:
        """Marks the session as issued at the current time"""
        self._created = int(time.time())
        self._changed = True


def _share_cookie_across_all_subdomains(
    request: web.BaseRequest, params: aiohttp_session._CookieParams
) -> aiohttp_session._CookieParams:
    """
    Shares cookie across all subdomains, by appending a dot (`.`) in front of the domain name
    overwrite domain from `None` (browser sets `example.com`) to `.example.com`
    """
    host = request.url.host
    if host is None:
        raise SessionValueError(invalid="host", host=host, request_url=request.url, params=params)

    params["domain"] = f".{host.lstrip('.')}"

    return params


class SharedCookieEncryptedCookieStorage(EncryptedCookieStorage):
    # the library constructs plain Session objects in load_session/new_session;
    # the overrides below pin it to StableCreatedSession (the session-revocation
    # check needs a creation time that incidental writes do not move)

    async def new_session(self) -> aiohttp_session.Session:
        return StableCreatedSession(None, data=None, new=True, max_age=self.max_age)

    async def load_session(self, request: web.Request) -> aiohttp_session.Session:
        # --------------------------------------------------------
        # WARNING: taken and adapted from `EncryptedCookieStorage.load_session`;
        # only the constructed class differs. Adjust if the library changes.
        # --------------------------------------------------------
        assert aiohttp_session.__version__ == "2.12.1"  # nosec

        cookie = self.load_cookie(request)
        if cookie is None:
            return StableCreatedSession(None, data=None, new=True, max_age=self.max_age)

        try:
            data = self._decoder(self._fernet.decrypt(cookie.encode("utf-8"), ttl=self.max_age).decode("utf-8"))
            return StableCreatedSession(None, data=data, new=False, max_age=self.max_age)
        except InvalidToken:
            _logger.warning("Cannot decrypt cookie value, create a new fresh session")
            return StableCreatedSession(None, data=None, new=True, max_age=self.max_age)

    async def save_session(
        self,
        request: web.Request,
        response: web.StreamResponse,
        session: aiohttp_session.Session,
    ) -> None:
        # link response to originating request (allows to detect the original request url)
        response._req = request  # pylint:disable=protected-access  # noqa: SLF001

        await super().save_session(request, response, session)

    def save_cookie(
        self,
        response: web.StreamResponse,
        cookie_data: str,
        *,
        max_age: int | None = None,
    ) -> None:
        params = self._cookie_params.copy()
        request = response._req  # pylint:disable=protected-access  # noqa: SLF001
        if not request:
            raise SessionValueError(
                invalid="request",
                invalid_request=request,
                response=response,
                params=params,
            )

        params = _share_cookie_across_all_subdomains(request, params)

        # --------------------------------------------------------
        # WARNING: the code below is taken and adapted from the superclass
        # implementation `AbstractStorage.save_cookie`
        # Adjust in case the base library changes.
        assert aiohttp_session.__version__ == "2.12.1"  # nosec
        # --------------------------------------------------------

        if max_age is not None:
            params["max_age"] = max_age
            t = time.gmtime(time.time() + max_age)
            params["expires"] = time.strftime("%a, %d-%b-%Y %T GMT", t)

        if not cookie_data:
            response.del_cookie(
                self._cookie_name,
                domain=params.get("domain"),
                path=params.get("path", "/"),
            )
        else:
            response.set_cookie(self._cookie_name, cookie_data, **params)
