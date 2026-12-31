from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status

from app.api.deps import get_app_settings, get_auth_service, get_user_service
from app.core.config import Settings
from app.core.errors import NotFoundError
from app.schemas.auth import DemoAccount, LoginRequest, TokenResponse
from app.schemas.user import UserOut
from app.security.cookies import clear_auth_cookies, set_csrf_cookie, set_refresh_cookie
from app.security.csrf import check_origin, verify_csrf
from app.security.dependencies import CurrentUser, extract_bearer, get_current_user
from app.services.auth_service import AuthService, IssuedSession
from app.services.user_service import UserService

router = APIRouter(prefix="/auth", tags=["auth"])


def _apply_session_cookies(response: Response, issued: IssuedSession, settings: Settings) -> None:
    set_refresh_cookie(response, issued.refresh_token, settings, max_age=issued.refresh_max_age)
    set_csrf_cookie(response, issued.csrf_token, settings, max_age=issued.refresh_max_age)


@router.post("/login", response_model=TokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    check_origin(request, settings)
    issued = await service.login(body.username, body.password)
    _apply_session_cookies(response, issued, settings)
    return issued.response


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_app_settings),
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    refresh_cookie = request.cookies.get(settings.refresh_cookie_name)
    if refresh_cookie:
        verify_csrf(request, settings)
    else:
        # No refresh token means nothing to protect against CSRF: still enforce the Origin check, then let the
        # service answer 401 no_refresh_token (docs/api.md) instead of a misleading 403 csrf_failed.
        check_origin(request, settings)
    issued = await service.refresh(refresh_cookie)
    _apply_session_cookies(response, issued, settings)
    return issued.response


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    settings: Settings = Depends(get_app_settings),
    service: AuthService = Depends(get_auth_service),
) -> Response:
    refresh_cookie = request.cookies.get(settings.refresh_cookie_name)
    if refresh_cookie:
        verify_csrf(request, settings)
    else:
        check_origin(request, settings)
    await service.logout(refresh_cookie, extract_bearer(request))
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_auth_cookies(response, settings)
    return response


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def logout_all(
    user: CurrentUser = Depends(get_current_user),
    settings: Settings = Depends(get_app_settings),
    service: AuthService = Depends(get_auth_service),
) -> Response:
    await service.logout_all(user.id, user.jti, user.token_exp)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_auth_cookies(response, settings)
    return response


@router.get("/me", response_model=UserOut)
async def me(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
    service: UserService = Depends(get_user_service),
) -> UserOut:
    db_user = await service.users.get(user.id)
    if db_user is None:  # pragma: no cover - get_current_user already checked
        raise NotFoundError()
    return UserOut.model_validate(db_user)


@router.get("/demo-accounts", response_model=list[DemoAccount])
async def demo_accounts(
    settings: Settings = Depends(get_app_settings),
    service: UserService = Depends(get_user_service),
) -> list[DemoAccount]:
    if not settings.demo_mode:
        raise NotFoundError()
    return await service.demo_accounts()
