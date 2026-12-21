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
import httpx2
from soar_sdk.asset import AssetField, BaseAsset, FieldCategory
from soar_sdk.exceptions import ActionFailure

API_URL = "https://honeydb.io/api/"
DEFAULT_TIMEOUT = 30


class Asset(BaseAsset):
    api_id: str = AssetField(
        description="HoneyDB API ID", category=FieldCategory.CONNECTIVITY
    )
    api_key: str = AssetField(
        description="Threat information API Key",
        sensitive=True,
        category=FieldCategory.CONNECTIVITY,
    )


def request(
    asset: Asset,
    endpoint: str,
    *,
    headers: httpx2.Headers | None = None,
    params: httpx2.QueryParams | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> httpx2.Response:
    request_headers = httpx2.Headers(headers)
    request_headers["X-HoneyDb-ApiId"] = asset.api_id
    request_headers["X-HoneyDb-ApiKey"] = asset.api_key
    try:
        with httpx2.Client(timeout=timeout, follow_redirects=False) as client:
            return client.get(
                f"{API_URL}{endpoint}", headers=request_headers, params=params
            )
    except (httpx2.RequestError, httpx2.InvalidURL, UnicodeError) as exc:
        raise ActionFailure(f"HoneyDB request failed ({type(exc).__name__})") from exc


def get_rows(asset: Asset, endpoint: str, *, retired_feed: bool = False) -> list[dict]:
    response = request(asset, endpoint)
    if retired_feed and response.status_code in (404, 410):
        return []
    if not response.is_success:
        raise ActionFailure(
            f"HoneyDB returned HTTP {response.status_code} for {endpoint}"
        )
    if not response.content:
        return []
    try:
        rows = response.json()
    except ValueError as exc:
        raise ActionFailure(f"HoneyDB returned invalid JSON for {endpoint}") from exc
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ActionFailure(
            f"HoneyDB returned an unexpected feed format for {endpoint}"
        )
    return rows
