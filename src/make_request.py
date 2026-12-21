# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
import re
from urllib.parse import unquote

import httpx2
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from .api import DEFAULT_TIMEOUT, Asset, request


class HoneyDBRequestParams(MakeRequestParams):
    http_method: str = Param(
        description="HTTP method. HoneyDB supports GET in this action.",
        value_list=["GET"],
        default="GET",
    )
    endpoint: str = Param(
        description="HoneyDB API path, such as /api/services or ip/8.8.8.8"
    )


def make_request(params: HoneyDBRequestParams, asset: Asset) -> MakeRequestOutput:
    """Make an authenticated GET request to a HoneyDB API endpoint."""
    if params.http_method.strip().upper() != "GET" or params.body:
        raise ActionFailure("Use GET with an empty request body")
    if not params.verify_ssl:
        raise ActionFailure("HoneyDB API requests require certificate verification")
    timeout = params.timeout if params.timeout is not None else DEFAULT_TIMEOUT
    if timeout <= 0:
        raise ActionFailure("Timeout must be a positive number of seconds")

    endpoint = params.endpoint.strip()
    decoded = unquote(endpoint)
    if (
        not decoded.strip("/")
        or decoded.startswith("//")
        or not re.fullmatch(r"[a-zA-Z0-9._~:/-]+", decoded)
        or any(segment in {".", ".."} for segment in decoded.split("/"))
        or ":" in decoded.lstrip("/").split("/", 1)[0]
    ):
        raise ActionFailure("Enter a relative HoneyDB API path without a query string")
    endpoint = endpoint.removeprefix("/").removeprefix("api/")
    if not endpoint or endpoint.startswith("/"):
        raise ActionFailure("Enter an endpoint under /api/")

    try:
        header_data = json.loads(params.headers) if params.headers else {}
    except ValueError as exc:
        raise ActionFailure("Headers must be a JSON object with string values") from exc
    if not isinstance(header_data, dict) or any(
        not isinstance(value, str) for value in header_data.values()
    ):
        raise ActionFailure("Headers must be a JSON object with string values")
    try:
        headers = httpx2.Headers(header_data)
    except UnicodeError as exc:
        raise ActionFailure(
            "Header names and values must use ASCII characters"
        ) from exc
    if set(headers.keys()) & {
        "host",
        "x-honeydb-apiid",
        "x-honeydb-apikey",
        "authorization",
        "proxy-authorization",
    }:
        raise ActionFailure(
            "HoneyDB uses the asset credentials and its own Host header"
        )

    query = params.query_parameters or ""
    try:
        query = json.loads(query)
    except ValueError:
        query = query.lstrip("?")
    if not isinstance(query, dict | str):
        raise ActionFailure("Query parameters must be a JSON object or query string")

    response = request(
        asset,
        endpoint,
        headers=headers,
        params=httpx2.QueryParams(query),
        timeout=timeout,
    )
    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )
