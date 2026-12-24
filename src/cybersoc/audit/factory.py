from cybersoc.security.policy import load_policy
from cybersoc.security.redaction import Redactor
from cybersoc.shared.factory import Settings

from .sink import SqliteAuditSink


def create_audit_sink(settings: Settings) -> SqliteAuditSink:
    return SqliteAuditSink(settings.database_path, Redactor(load_policy().sensitive_fields))
