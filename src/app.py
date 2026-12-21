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
from soar_sdk.app import App

from .api import Asset, get_rows
from .lookup_ip import LookupIpOutput, LookupIpSummary, lookup_ip
from .make_request import make_request


app = App(
    name="HoneyDB",
    app_type="information",
    logo="logo_honeydb.svg",
    logo_dark="logo_honeydb_dark.svg",
    product_vendor="HoneyDB",
    product_name="HoneyDB",
    publisher="Splunk",
    appid="5108aa7a-1c0c-4ed7-85a5-717dc6ee7f83",
    fips_compliant=True,
    asset_cls=Asset,
)


@app.test_connectivity()
def test_connectivity(asset: Asset) -> None:
    """Validate the asset configuration for connectivity."""
    get_rows(asset, "bad-hosts")


app.register_action(
    action=lookup_ip,
    identifier="lookup_ip",
    name="lookup ip",
    description="Check for the presence of an IP in a threat intelligence feed",
    verbose="Select Both, Bad Hosts, or Twitter. HoneyDB has retired the Twitter feed. When the feed endpoint is unavailable, "
    "Both returns Bad Hosts results and Twitter returns an empty result.",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=LookupIpOutput,
    summary_type=LookupIpSummary,
)

make_request_action = app.make_request()(make_request)
make_request_action.meta.read_only = True
make_request_action.meta.verbose = (
    "Enter a HoneyDB API path and optional query parameters. "
    "Check status_code for the HTTP outcome. The response body is returned even for HTTP errors."
)


if __name__ == "__main__":
    app.cli()
