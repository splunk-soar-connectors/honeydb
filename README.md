# HoneyDB

Publisher: Splunk <br>
Connector Version: 2.0.11 <br>
Product Vendor: HoneyDB <br>
Product Name: HoneyDB <br>
Minimum Product Version: 7.0.0

Performs investigative actions on the HoneyDB service

### Configuration variables

This table lists the configuration variables required to operate HoneyDB. These variables are specified when configuring a HoneyDB asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**api_id** | required | string | HoneyDB API ID |
**api_key** | required | password | Threat information API Key |

### Supported Actions

[test connectivity](#action-test-connectivity) - Validate the asset configuration for connectivity. <br>
[lookup ip](#action-lookup-ip) - Check for the presence of an IP in a threat intelligence feed <br>
[make request](#action-make-request) - Make an authenticated GET request to a HoneyDB API endpoint.

## action: 'test connectivity'

Validate the asset configuration for connectivity.

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'lookup ip'

Check for the presence of an IP in a threat intelligence feed

Type: **investigate** <br>
Read only: **True**

Select Both, Bad Hosts, or Twitter. HoneyDB has retired the Twitter feed. When the feed endpoint is unavailable, Both returns Bad Hosts results and Twitter returns an empty result.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**ip** | required | IP to lookup | string | `ip` |
**feed** | optional | Source feed: 'Both', 'Bad Hosts', 'Twitter' | string | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.ip | string | `ip` | |
action_result.parameter.feed | string | | |
action_result.data.\*.ip | string | `ip` | |
action_result.data.\*.feed | string | | |
action_result.data.\*.count | numeric | | |
action_result.data.\*.last_seen | string | | 2017-07-27 |
action_result.data.\*.tweet.id | string | | |
action_result.data.\*.tweet.created | string | | 2017-07-27 |
action_result.data.\*.tweet.screen_name | string | | |
action_result.data.\*.tweet.text | string | | |
action_result.summary.ip | string | | 45.79.12.9 |
action_result.summary.bad_hosts_count | numeric | | 623 |
action_result.summary.bad_hosts_last_seen | string | | 2017-07-27 |
action_result.summary.twitter_count | numeric | | 712 |
action_result.summary.twitter_last_seen | string | | 2017-07-30 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'make request'

Make an authenticated GET request to a HoneyDB API endpoint.

Type: **generic** <br>
Read only: **True**

Enter a HoneyDB API path and optional query parameters. Check status_code for the HTTP outcome. The response body is returned even for HTTP errors.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**http_method** | required | HTTP method. HoneyDB supports GET in this action. | string | |
**endpoint** | required | HoneyDB API path, such as /api/services or ip/8.8.8.8 | string | |
**headers** | optional | The headers to send with the request (JSON object). An example is {'Content-Type': 'application/json'} | string | |
**query_parameters** | optional | Parameters to append to the URL (JSON object or query string). An example is ?key=value&key2=value2 | string | |
**body** | optional | The body to send with the request (JSON object). An example is {'key': 'value', 'key2': 'value2'} | string | |
**timeout** | optional | The timeout for the request in seconds. | numeric | |
**verify_ssl** | optional | Whether to verify the SSL certificate. Default is True. | boolean | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.http_method | string | | |
action_result.parameter.endpoint | string | | |
action_result.parameter.headers | string | | |
action_result.parameter.query_parameters | string | | |
action_result.parameter.body | string | | |
action_result.parameter.timeout | numeric | | |
action_result.parameter.verify_ssl | boolean | | |
action_result.data.\*.status_code | numeric | | 200 404 500 |
action_result.data.\*.response_body | string | | {"key": "value"} |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
