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
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src import api
from src.lookup_ip import LookupIpParams, lookup_ip
from src.make_request import HoneyDBRequestParams, make_request


@pytest.fixture
def asset():
    return api.Asset(api_id="example-id", api_key="example-key")


def test_lookup_with_retired_twitter_feed(asset, monkeypatch):
    def response(request_asset, endpoint):
        assert request_asset == asset
        if endpoint == "bad-hosts":
            return httpx2.Response(
                200,
                json=[
                    {
                        "remote_host": "192.0.2.10",
                        "count": "3",
                        "last_seen": "2026-12-01",
                    }
                ],
            )
        assert endpoint == "twitter-threat-feed"
        return httpx2.Response(404)

    monkeypatch.setattr(api, "request", response)
    soar = Mock()
    rows = lookup_ip(LookupIpParams(ip="192.0.2.10"), soar, asset)
    assert [row.model_dump() for row in rows] == [
        {
            "ip": "192.0.2.10",
            "feed": "Bad Hosts",
            "count": 3,
            "last_seen": "2026-12-01",
            "tweet": {"id": None, "created": None, "screen_name": None, "text": None},
        }
    ]
    summary = soar.set_summary.call_args.args[0]
    assert summary.bad_hosts_count == 3
    assert summary.twitter_count == 0
    assert summary.twitter_last_seen is None


def test_lookup_does_not_suppress_twitter_auth_errors(asset, monkeypatch):
    monkeypatch.setattr(api, "request", lambda *_: httpx2.Response(401))
    result = lookup_ip(LookupIpParams(ip="192.0.2.10", feed="Twitter"), Mock(), asset)
    assert result.get_status() is False
    assert "HTTP 401" in result.get_message()
    assert result.get_param() == {"ip": "192.0.2.10", "feed": "Twitter"}
    assert result.get_summary()["twitter_count"] == 0


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://example.com/",
        "//example.com",
        "/api/%2e%2e/login",
        "services?format=json",
    ],
)
def test_make_request_rejects_paths_outside_api(asset, endpoint):
    with pytest.raises(ActionFailure, match="relative HoneyDB API path"):
        make_request(HoneyDBRequestParams(endpoint=endpoint), asset)


def test_make_request_sends_credentials_and_returns_http_error(asset, monkeypatch):
    def handler(request):
        assert request.url == httpx2.URL("https://honeydb.io/api/services?format=csv")
        assert request.headers["X-HoneyDb-ApiId"] == asset.api_id
        assert request.headers["X-HoneyDb-ApiKey"] == asset.api_key
        assert request.headers["accept"] == "text/csv"
        return httpx2.Response(429, text="Request quota exceeded")

    real_client = httpx2.Client
    monkeypatch.setattr(
        api.httpx2,
        "Client",
        lambda **kwargs: real_client(transport=httpx2.MockTransport(handler), **kwargs),
    )
    response = make_request(
        HoneyDBRequestParams(
            endpoint="/api/services",
            query_parameters='{"format":"csv"}',
            headers='{"Accept":"text/csv"}',
        ),
        asset,
    )
    assert response.model_dump() == {
        "status_code": 429,
        "response_body": "Request quota exceeded",
    }
