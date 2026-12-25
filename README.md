# SentinelOne v2 connector for FortiSOAR

Fetches SentinelOne threats in any number, records verdicts, isolates and scans computers, blocks hashes and searches events.
It installs beside the shipped SentinelOne connector (3.5.3) and does not change it.

**Status.** Every parameter and path is checked against the API reference that SentinelOne publishes, and the actions and sample
playbooks run against a mock of the API. Nothing has been tested against a live SentinelOne console yet.

## Set it up

1. In the SentinelOne console open Settings, Users, Service Users, and create a service user. Give it a role with the permissions
   of the actions you use: [docs/permissions.md](docs/permissions.md). Its scope (account or site) limits what the connector can see.
2. Copy the API token. SentinelOne shows it once, and it has an expiry date.
3. In FortiSOAR install the connector and add a configuration.

| Field | Value |
|---|---|
| Server URL | The address of your console, for example `https://example.sentinelone.net` |
| API Token | The token from step 2 |
| Timeout | Seconds to wait for each answer. 60 suits most consoles |
| Verify SSL | Leave it on |

The configuration is healthy when the token can read threats (`Threats.view`).

For data ingestion, open Data Ingestion on the configuration. A run reads every threat that was created or changed since the last one.
Alerts are updated by threat ID. The status an analyst set in FortiSOAR is never overwritten.

## Move from SentinelOne 3.5.3

Configurations are not shared. Actions keep their names where they still exist, but most outputs and some inputs differ.

| 3.5.3 | v2 |
|---|---|
| Mark Threat as Benign | Set Analyst Verdict, False Positive |
| Create Query and Get Query ID, Get Query Status, Get Events, Get Events by Type, Cancel Running Query | Run Query. SentinelOne turns the old API off on 15 February 2027 |
| Get Application Count | Get Applications, `totalItems` |
| Free Text Filters | Search Text and the filters of each action |
| Forensics actions | Get Threat Events and Get Threat Timeline. The old calls are not in the published API |
| Get Hash Details, reputation rank | Get Hash Verdict |
| Login with user name and password | API token of a service user |
| An empty agent ID in a scan, message or reconnect action meant every agent | It is refused. Choose Every Agent in a Scope |
| A failed call returned its error as a result | The step fails, with the reason |

## Sample playbooks

| Playbook | What it does | Permissions |
|---|---|---|
| Investigate: Explain a Threat | Events, timeline, file verdict and other computers with the file, written as a note | Threats.view, Blacklist.view |
| Contain: Isolate a Computer | Asks, then isolates, quarantines, scans and reads back | Threats.view, Threats.quarantine, Threats.updateIncidentStatus, Endpoints.view, Endpoints.disconnectFromNetwork, Endpoints.initiateScan |
| Release: Reconnect and Close | Asks, then sets the verdict, reconnects, resolves and reads back | Threats.view, Threats.updateAnalystVerdict, Threats.updateIncidentStatus, Endpoints.view, Endpoints.abortScan, Endpoints.reconnectToNetwork |
| Hunt and Block: One File Everywhere | Searches 14 days of events, asks, then blocks the hash | Skylight Query API.view, Blacklist.view, Blacklist.create |
| Evidence: Collect from a Computer | Tells the user, collects logs and the threat file in the console | Threats.view, Threats.fetchThreatFile, Endpoints.view, Endpoints.sendMessage, Endpoints.FetchLogs |
| Notes: Correct the Newest Note | Changes or deletes the newest note | Threats.view |
| Report: Vulnerable Applications | Counts risks and saves them as CSV | Applications Page.view, Applications Page.viewRisks |
| Report: State of All Computers | Counts computers, infected and isolated ones, and rule alerts | Endpoints.view, Custom Alerts.view |

Two actions are in no sample on purpose: Get Agent Passphrase, because the secret would stay in the run log, and Execute an API Request.

## Work on it

`scripts/build.sh` writes `info.json`, `docs/permissions.md` and the playbooks. `pytest tests` runs without a box or a console;
`tests/test_mock.py` says how to run against mockpack.

## License

MIT, see [LICENSE](LICENSE). The API names in `tests/api_names.json` come from the reference that SentinelOne publishes on GitHub.
