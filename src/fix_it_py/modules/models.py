from enum import StrEnum


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class RiskLevel(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"


class FixType(StrEnum):
    registry = "registry"
    command = "command"
