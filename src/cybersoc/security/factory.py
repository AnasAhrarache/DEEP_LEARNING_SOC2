from cybersoc.shared.factory import Settings

from .guard import PolicyGuard
from .policy import load_policy


def create_guard(settings: Settings) -> PolicyGuard:
    return PolicyGuard(load_policy())
