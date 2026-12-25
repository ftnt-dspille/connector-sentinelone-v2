"""Models of the answers of this connector's actions.

The envelopes (data, pagination, truncated, affected) are made by operations.py. The records come from the API reference that
SentinelOne publishes. tests/test_mock.py checks every answer of the mock against these models; no live console has been
checked yet. Records keep fields that are not listed here."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, RootModel


class Record(BaseModel):
    model_config = ConfigDict(extra='allow')


class Pagination(Record):
    nextCursor: str | None = None
    totalItems: int | None = None


class Listed(BaseModel):
    model_config = ConfigDict(extra='forbid')
    pagination: Pagination
    truncated: bool | None = None


class Affected(Record):
    affected: int


class ThreatInfo(Record):
    threatName: str | None = None
    classification: str | None = None
    confidenceLevel: str | None = None
    analystVerdict: str
    incidentStatus: str
    mitigationStatus: str
    filePath: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    createdAt: str
    updatedAt: str


class AgentRealtimeInfo(Record):
    agentId: str | None = None
    agentComputerName: str | None = None
    agentNetworkStatus: str | None = None
    agentOsType: str | None = None


class Threat(Record):
    id: str
    threatInfo: ThreatInfo
    agentRealtimeInfo: AgentRealtimeInfo


class Threats(Listed):
    data: list[Threat]


class ThreatDetails(RootModel[list[Threat]]):
    pass


class Event(Record):
    id: str | None = None
    eventType: str | None = None
    createdAt: str | None = None
    processName: str | None = None


class Events(Listed):
    data: list[Event]


class TimelineEntry(Record):
    id: str
    activityType: int
    createdAt: str
    primaryDescription: str | None = None
    secondaryDescription: str | None = None


class Timeline(Listed):
    data: list[TimelineEntry]


class Note(Record):
    id: str
    text: str
    createdAt: str | None = None
    updatedAt: str | None = None


class Notes(Listed):
    data: list[Note]


class Success(Record):
    success: bool


class HashVerdict(Record):
    verdict: str | None = None


class BlocklistItem(Record):
    id: str
    osType: str
    value: str | None = None
    sha256Value: str | None = None
    type: str | None = None
    description: str | None = None


class Blocklist(Listed):
    data: list[BlocklistItem]


class BlocklistCreated(RootModel[list[BlocklistItem]]):
    pass


class Agent(Record):
    id: str
    computerName: str
    networkStatus: str | None = None
    isActive: bool | None = None
    infected: bool | None = None
    osType: str | None = None
    agentVersion: str | None = None
    lastLoggedInUserName: str | None = None


class Agents(Listed):
    data: list[Agent]


class Total(Record):
    total: int


class InstalledApplication(Record):
    name: str
    publisher: str | None = None
    version: str | None = None


class InstalledApplications(RootModel[list[InstalledApplication]]):
    pass


class Passphrase(Record):
    id: str | None = None
    computerName: str | None = None
    passphrase: str | None = None


class Passphrases(Listed):
    data: list[Passphrase]


class Application(Record):
    applicationName: str
    applicationVendor: str | None = None
    endpointsCount: int | None = None


class Applications(Listed):
    data: list[Application]


class Risk(Record):
    cveId: str
    severity: str | None = None
    application: str | None = None
    applicationId: str | None = None
    endpointName: str | None = None


class Risks(Listed):
    data: list[Risk]


class ApplicationCve(Record):
    cveId: str
    severity: str | None = None


class ApplicationCves(Listed):
    data: list[ApplicationCve]


class RuleAlerts(Listed):
    data: list[Record]


class QueryResult(BaseModel):
    """PowerQuery answers rows and columns, Event Search answers whole events and truncated."""
    model_config = ConfigDict(extra='forbid')
    data: list[dict[str, Any]]
    count: int
    matchCount: float | None = None
    startTime: str
    endTime: str
    columns: list[str] | None = None
    truncated: bool | None = None


class Attachment(Record):
    """The Attachments record that FortiSOAR created for the CSV file."""


class AnyAnswer(RootModel[Any]):
    """Whatever the called part of the API answers."""


OPERATION_MODELS: dict[str, type[BaseModel]] = {
    'fetch_threats': Threats, 'list_all_threats': Threats, 'get_threat_details': ThreatDetails,
    'get_threat_events': Events, 'get_threat_timeline': Timeline,
    'set_analyst_verdict': Affected, 'change_incident_status': Affected, 'mitigate_threats': Affected, 'fetch_threat_file': Affected,
    'add_note_to_a_threat': Affected, 'get_threat_notes': Notes, 'update_threat_note': Note, 'delete_threat_note': Success,
    'get_hash_details': HashVerdict, 'create_blacklist_item': BlocklistCreated, 'get_blocklist': Blocklist,
    'get_agents': Agents, 'get_agent_count': Total, 'get_agent_application': InstalledApplications, 'get_agent_passphrase': Passphrases,
    'agent_action': Affected, 'reconnect_agent': Affected, 'initiate_agent_scan': Affected, 'abort_agent_scan': Affected,
    'broadcast_message_to_agent': Affected, 'fetch_agent_logs': Affected,
    'get_applications': Applications, 'get_cve': Risks, 'get_application_cve': ApplicationCves, 'export_applications_risk': Attachment,
    'get_alerts': RuleAlerts, 'run_query': QueryResult, 'custom_endpoint': AnyAnswer,
}
