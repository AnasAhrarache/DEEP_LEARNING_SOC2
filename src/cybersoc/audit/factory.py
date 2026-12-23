from cybersoc.shared.factory import Settings

from .sink import SqliteAuditSink


def create_audit_sink(settings: Settings) -> SqliteAuditSink:
    return SqliteAuditSink(settings.database_path)
