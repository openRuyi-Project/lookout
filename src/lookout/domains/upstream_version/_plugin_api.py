# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Typed runtime bridge to nvchecker.api for PEP 420 nvchecker_source plugins."""

import importlib
from collections.abc import Awaitable, Callable
from typing import Any, Never, Protocol


class HttpResponse(Protocol):
    """Minimal subset of nvchecker's HTTP response consumed by sparse index readers."""

    @property
    def body(self) -> bytes: ...


class HttpSession(Protocol):
    """Minimal subset of nvchecker.api.session used by custom source plugins."""

    def get(self, url: str) -> Awaitable[HttpResponse]: ...


class AsyncCacheLike(Protocol):
    """Minimal subset of nvchecker.api.AsyncCache consumed by custom source plugins."""

    def get_json(self, url: str) -> Awaitable[Any]: ...

    def get(self, key: str, fn: Callable[[str], Awaitable[Any]]) -> Awaitable[Any]: ...


def raise_version_error(msg: str, *, cause: BaseException | None = None) -> Never:
    """Translate provider failures using the worker's installed nvchecker API."""
    error: type[Exception] = importlib.import_module("nvchecker.api").GetVersionError
    raise error(msg) from cause


def get_session() -> HttpSession:
    """Resolve nvchecker.api.session lazily inside a running nvchecker worker."""
    session: HttpSession = importlib.import_module("nvchecker.api").session
    return session
