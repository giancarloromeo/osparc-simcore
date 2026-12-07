# pylint: disable=redefined-outer-name
# pylint: disable=too-many-arguments
# pylint: disable=unused-argument
# pylint: disable=unused-variable
# pylint: disable=protected-access

"""SEC-WS-56: a password write (change-password / reset completion) revokes every
session issued before it, on every surface that resolves identity through the
security plugin's session identity policy (REST, forwardAuth, socket.io).

The per-process cache of the password-write epoch bounds eviction latency; tests
clear it explicitly to simulate window expiry.
"""

import asyncio
import json
import time
from collections.abc import AsyncIterator

import pytest
from aiohttp.test_utils import TestClient
from cryptography import fernet
from pytest_mock import MockerFixture, MockType
from pytest_simcore.helpers.assert_checks import assert_status
from pytest_simcore.helpers.webserver_login import LoggedUser, NewUser, UserInfoDict
from servicelib.aiohttp import status
from servicelib.rest_constants import X_PRODUCT_NAME_HEADER
from servicelib.utils_secrets import generate_password
from settings_library.utils_session import DEFAULT_SESSION_COOKIE_NAME
from simcore_service_webserver.login import constants as login_constants
from simcore_service_webserver.security import security_service
from simcore_service_webserver.session import _password_write_epoch
from simcore_service_webserver.session.settings import get_plugin_settings as get_session_settings
from sqlalchemy.exc import SQLAlchemyError
from yarl import URL

pytest_simcore_core_services_selection = ["postgres", "redis", "rabbit"]
pytest_simcore_ops_services_selection = []


@pytest.fixture(autouse=True)
async def clear_epoch_cache() -> AsyncIterator[None]:
    await _password_write_epoch.clear_epoch_cache()
    yield
    await _password_write_epoch.clear_epoch_cache()


def _build_session_cookie(app, identity: str, *, created_offset_s: int = 0) -> dict[str, str]:
    fernet_key = get_session_settings(app).SESSION_SECRET_KEY.get_secret_value()
    cipher = fernet.Fernet(fernet_key)
    data = {
        "created": int(time.time()) + created_offset_s,
        "session": {"AIOHTTP_SECURITY": identity},
        "path": "/",
    }
    return {DEFAULT_SESSION_COOKIE_NAME: cipher.encrypt(json.dumps(data).encode("utf-8")).decode("utf-8")}


async def _login(client: TestClient, user: UserInfoDict) -> None:
    url = client.app.router["auth_login"].url_for()
    response = await client.post(f"{url}", json={"email": user["email"], "password": user["raw_password"]})
    await assert_status(response, status.HTTP_200_OK, login_constants.MSG_LOGGED_IN)


async def _me_status(client: TestClient, *, cookies: dict[str, str] | None = None) -> int:
    url = client.app.router["get_my_profile"].url_for()
    response = await client.get(f"{url}", cookies=cookies)
    return response.status


async def _change_password(client: TestClient, user: UserInfoDict, new_password: str) -> None:
    # cookie creation is second-precision: ensure the write is NOT in the same second
    # as the sessions under test, so revocation is deterministic
    await asyncio.sleep(1)
    url = client.app.router["auth_change_password"].url_for()
    response = await client.post(
        f"{url}",
        json={"current": user["raw_password"], "new": new_password, "confirm": new_password},
    )
    await assert_status(response, status.HTTP_200_OK, login_constants.MSG_PASSWORD_CHANGED)


async def _reset_password_with_emailed_code(
    client: TestClient, user: UserInfoDict, notifications_mock: MockType
) -> str:
    """victim-driven reset: initiate, take the code from the email, complete; returns new password"""
    await asyncio.sleep(1)  # see _change_password: keep the write out of the issuance second
    initiate_url = client.app.router["initiate_reset_password"].url_for()
    response = await client.post(f"{initiate_url}", json={"email": user["email"]})
    await assert_status(response, status.HTTP_200_OK, login_constants.MSG_EMAIL_SENT.format(**user))

    context = notifications_mock.call_args.kwargs["context"]
    code = URL(context["link"]).parts[-1]

    complete_url = client.app.router["complete_reset_password"].url_for(code=code)
    new_password = generate_password(12)
    response = await client.post(complete_url.path, json={"password": new_password, "confirm": new_password})
    await assert_status(response, status.HTTP_200_OK, login_constants.MSG_PASSWORD_CHANGED)
    return new_password


async def test_change_password_evicts_other_sessions_but_keeps_caller(
    client: TestClient, other_client: TestClient, user_password: str
):
    assert client.app
    async with LoggedUser(client) as user:
        await _login(other_client, user)
        assert await _me_status(client) == status.HTTP_200_OK
        assert await _me_status(other_client) == status.HTTP_200_OK

        await _change_password(client, user, new_password=user_password)

        # caller's own session self-refreshed at the write
        assert await _me_status(client) == status.HTTP_200_OK

        # once the cached epoch refreshes, every other session is gone
        await _password_write_epoch.clear_epoch_cache()
        assert await _me_status(other_client) == status.HTTP_401_UNAUTHORIZED


async def test_reset_password_revokes_sessions_copied_before_recovery(
    client: TestClient,
    mocked_notifications_service_send_message_from_template: MockType,
):
    """chain-4 regression: an attacker holding a copy of the victim's cookie loses it
    when the victim completes a password reset"""
    assert client.app
    async with NewUser(app=client.app) as user:
        stolen = _build_session_cookie(client.app, user["email"])
        assert await _me_status(client, cookies=stolen) == status.HTTP_200_OK

        new_password = await _reset_password_with_emailed_code(
            client, user, mocked_notifications_service_send_message_from_template
        )

        await _password_write_epoch.clear_epoch_cache()
        assert await _me_status(client, cookies=stolen) == status.HTTP_401_UNAUTHORIZED

        # the fresh password logs in again: session issued after the epoch survives
        login_url = client.app.router["auth_login"].url_for()
        response = await client.post(f"{login_url}", json={"email": user["email"], "password": new_password})
        await assert_status(response, status.HTTP_200_OK, login_constants.MSG_LOGGED_IN)
        assert await _me_status(client) == status.HTTP_200_OK


async def test_forged_cookie_issued_before_last_password_write_is_evicted(client: TestClient):
    """deploy-time tightening: stateless cookies older than the epoch (e.g. minted
    by api-server before a rotation) die immediately, no secret rotation needed"""
    assert client.app
    async with NewUser(app=client.app) as user:
        fresh = _build_session_cookie(client.app, user["email"])
        old = _build_session_cookie(client.app, user["email"], created_offset_s=-3600)

        assert await _me_status(client, cookies=fresh) == status.HTTP_200_OK
        assert await _me_status(client, cookies=old) == status.HTTP_401_UNAUTHORIZED


async def test_anonymous_session_write_does_not_reissue_a_revoked_cookie(client: TestClient):
    """a route writing to the session (the captcha here) must not move the cookie's
    issuance time: if it did, replaying a revoked cookie on any anonymous session
    write would forward-date it past the epoch and undo the revocation"""
    assert client.app
    async with NewUser(app=client.app) as user:
        old = _build_session_cookie(client.app, user["email"], created_offset_s=-3600)
        assert await _me_status(client, cookies=old) == status.HTTP_401_UNAUTHORIZED

        captcha_url = client.app.router["create_captcha"].url_for()
        response = await client.get(f"{captcha_url}", cookies=old)
        assert response.status == status.HTTP_200_OK
        assert DEFAULT_SESSION_COOKIE_NAME in response.cookies

        await _password_write_epoch.clear_epoch_cache()
        replayed = {DEFAULT_SESSION_COOKIE_NAME: response.cookies[DEFAULT_SESSION_COOKIE_NAME].value}
        assert await _me_status(client, cookies=replayed) == status.HTTP_401_UNAUTHORIZED


async def test_forward_auth_session_revoked_after_change_password(
    client: TestClient, other_client: TestClient, user_password: str, default_product_name: str
):
    assert client.app
    headers = {X_PRODUCT_NAME_HEADER: default_product_name}
    async with LoggedUser(client) as user:
        await _login(other_client, user)
        check_url = client.app.router["check_auth"].url_for()
        assert (await other_client.get(f"{check_url}", headers=headers)).status == status.HTTP_204_NO_CONTENT

        await _change_password(client, user, new_password=user_password)
        await _password_write_epoch.clear_epoch_cache()

        assert (await other_client.get(f"{check_url}", headers=headers)).status == status.HTTP_401_UNAUTHORIZED


async def test_transparent_rehash_on_login_does_not_revoke_sessions(
    client: TestClient, other_client: TestClient, mocker: MockerFixture
):
    assert client.app
    async with LoggedUser(client) as user:
        await _login(other_client, user)
        assert await _me_status(client) == status.HTTP_200_OK

        # force the rehash branch of login: same password, upgraded hash parameters
        mocker.patch.object(security_service, "password_needs_rehash", return_value=True)
        await _login(client, user)

        await _password_write_epoch.clear_epoch_cache()
        assert await _me_status(other_client) == status.HTTP_200_OK


async def test_eviction_latency_bounded_by_epoch_cache_ttl(
    client: TestClient, other_client: TestClient, user_password: str
):
    assert client.app
    async with LoggedUser(client) as user:
        await _login(other_client, user)
        # stale session passes once (caches the pre-change epoch) — this is the SLA:
        assert await _me_status(other_client) == status.HTTP_200_OK

        await _change_password(client, user, new_password=user_password)

        # while the cached epoch is alive the stale session still passes...
        assert await _me_status(other_client) == status.HTTP_200_OK
        # ...and it is gone as soon as the cache window expires
        await _password_write_epoch.clear_epoch_cache()
        assert await _me_status(other_client) == status.HTTP_401_UNAUTHORIZED


async def test_epoch_read_failure_fails_open_and_warm_cache_still_revokes(client: TestClient, mocker: MockerFixture):
    assert client.app
    async with NewUser(app=client.app) as user:
        old = _build_session_cookie(client.app, user["email"], created_offset_s=-3600)

        # warm the cache through a normal read (revokes the old cookie)
        assert await _me_status(client, cookies=old) == status.HTTP_401_UNAUTHORIZED

        mocker.patch.object(_password_write_epoch, "_fetch_epoch", side_effect=SQLAlchemyError("down"))

        # warm cache: revocation survives the DB error
        assert await _me_status(client, cookies=old) == status.HTTP_401_UNAUTHORIZED

        # cold cache: no epoch available -> identity preserved (fail open, logged)
        await _password_write_epoch.clear_epoch_cache()
        assert await _me_status(client, cookies=old) == status.HTTP_200_OK
