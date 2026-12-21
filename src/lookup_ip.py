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
from ipaddress import IPv4Address

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from .api import Asset, get_rows


class LookupIpParams(Params):
    ip: str = Param(description="IP to lookup", primary=True, cef_types=["ip"])
    feed: str = Param(
        description="Source feed: 'Both', 'Bad Hosts', 'Twitter'",
        default="Both",
        required=False,
        value_list=["Both", "Bad Hosts", "Twitter"],
    )


class TweetOutput(ActionOutput):
    id: str | None = OutputField(column_name="Tweet ID")
    created: str | None = OutputField(
        column_name="Date Created", example_values=["2017-07-27"]
    )
    screen_name: str | None = OutputField(column_name="Twitter Account")
    text: str | None = OutputField(column_name="Tweet")


class LookupIpOutput(ActionOutput):
    ip: str = OutputField(cef_types=["ip"], column_name="IP")
    feed: str = OutputField(column_name="Source Feed")
    count: int = OutputField(column_name="Counts")
    last_seen: str | None = OutputField(
        column_name="Date Last Seen", example_values=["2017-07-27"]
    )
    tweet: TweetOutput


class LookupIpSummary(ActionOutput):
    ip: str = OutputField(example_values=["45.79.12.9"])
    bad_hosts_count: int = OutputField(example_values=[623])
    bad_hosts_last_seen: str | None = OutputField(example_values=["2017-07-27"])
    twitter_count: int = OutputField(example_values=[712])
    twitter_last_seen: str | None = OutputField(example_values=["2017-07-30"])


def _failed_lookup(
    params: LookupIpParams,
    message: str,
    summary: LookupIpSummary | None = None,
    rows: list[LookupIpOutput] | None = None,
) -> ActionResult:
    result = ActionResult(status=False, message=message, param=params.model_dump())
    if summary is not None:
        result.set_summary(summary.model_dump())
    for row in rows or []:
        result.add_data(row.model_dump())
    return result


def lookup_ip(params: LookupIpParams, soar: SOARClient[LookupIpSummary], asset: Asset):
    feed = params.feed.strip().lower() or "both"
    if feed not in ("both", "bad hosts", "twitter"):
        return _failed_lookup(
            params,
            f"Invalid option '{params.feed}'. Select 'Both', 'Bad Hosts', or 'Twitter'",
        )
    try:
        IPv4Address(params.ip)
    except ValueError:
        return _failed_lookup(params, "Enter a valid IPv4 address")

    ip = params.ip
    summary = LookupIpSummary(
        ip=ip,
        bad_hosts_count=0,
        bad_hosts_last_seen=None,
        twitter_count=0,
        twitter_last_seen=None,
    )
    output: list[LookupIpOutput] = []
    try:
        if feed in ("bad hosts", "both"):
            for row in get_rows(asset, "bad-hosts"):
                if row.get("remote_host") == ip:
                    result = LookupIpOutput(
                        ip=ip,
                        feed="Bad Hosts",
                        count=row["count"],
                        last_seen=row["last_seen"],
                        tweet=TweetOutput(
                            id=None, created=None, screen_name=None, text=None
                        ),
                    )
                    output.append(result)
                    summary.bad_hosts_count = result.count
                    summary.bad_hosts_last_seen = result.last_seen

        if feed in ("twitter", "both"):
            hosts = get_rows(asset, "twitter-threat-feed", retired_feed=True)
            for row in hosts:
                if row.get("remote_host") == ip:
                    summary.twitter_count = int(row["count"])
                    summary.twitter_last_seen = row["last_seen"]

            if hosts:
                for tweet in get_rows(
                    asset, f"twitter-threat-feed/{ip}", retired_feed=True
                ):
                    tweet_id = tweet["tweet_id"]
                    output.append(
                        LookupIpOutput(
                            ip=ip,
                            feed="Twitter",
                            count=summary.twitter_count,
                            last_seen=summary.twitter_last_seen,
                            tweet=TweetOutput(
                                id=str(tweet_id) if tweet_id is not None else None,
                                created=tweet["created"],
                                screen_name=tweet["screen_name"],
                                text=tweet["tweet_text"],
                            ),
                        )
                    )
    except ActionFailure as exc:
        return _failed_lookup(params, str(exc), summary, output)
    except (KeyError, TypeError, ValueError):
        return _failed_lookup(
            params, "HoneyDB returned an unexpected feed record", summary, output
        )

    soar.set_summary(summary)
    soar.set_message(
        f"Ip: {ip}, Bad hosts count: {summary.bad_hosts_count}, Bad hosts last seen: {summary.bad_hosts_last_seen}, "
        f"Twitter count: {summary.twitter_count}, Twitter last seen: {summary.twitter_last_seen}"
    )
    return output
