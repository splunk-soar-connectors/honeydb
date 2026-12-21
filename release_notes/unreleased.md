**Unreleased**
* Remove beautifulsoup4 from requirements.txt
* Migrated HoneyDB to Splunk SOAR SDK 10.1.1. The app requires Splunk SOAR 7.0.0 or later and packages Python 3.13 and 3.15 dependencies.
* Added the read-only `make request` action for HoneyDB API endpoints such as services, IP history, ASN risk, and CVE reports.
* Preserved the `lookup ip` action ID, inputs, data paths, summary paths, and table columns. The SDK generates the manifest and changes some display metadata, including the status example from `failed` to `failure` and the connectivity success message to `Test connectivity successful`.
* Kept the legacy Twitter feed options and output paths for existing playbooks. If HoneyDB responds with HTTP 404 or 410 for that feed, `Both` returns Bad Hosts results and `Twitter` returns an empty result. A blank feed uses the `Both` default. Invalid IPv4 input fails before contacting HoneyDB.
* The generated manifest adds standard status, message, and result-count paths to test connectivity. It omits two input examples and two output descriptions from the legacy lookup manifest without changing their datapaths.
