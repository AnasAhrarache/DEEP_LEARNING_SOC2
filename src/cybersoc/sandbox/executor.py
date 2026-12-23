"""Pure state change for one simulated action. Standard library only.

The same file runs inside the container (see sandbox/Dockerfile) and is imported by the server to
preview a change. It touches no host, no network and no file: it only maps a JSON state to a new one.
"""
import copy
import json
import sys

TARGET_PREFIX = {"block_ip": "ip:", "isolate_host": "host:", "disable_user": "user:"}


def apply_action(state, action_type, target_id, reference):
    """Return a new state. `state` has the keys hosts, users, firewall_rules and tickets."""
    after = copy.deepcopy(state)
    prefix = TARGET_PREFIX.get(action_type)
    if prefix:
        if not target_id or not target_id.startswith(prefix):
            raise ValueError("target type does not match the action")
        name = target_id[len(prefix):]
        if action_type == "block_ip":
            after["firewall_rules"][name] = "deny"
        elif action_type == "isolate_host":
            after["hosts"][name] = "isolated"
        else:
            after["users"][name] = "disabled"
    elif action_type == "create_ticket":
        after["tickets"][reference] = "open"
    elif action_type != "no_action":
        raise ValueError("unknown action")
    return after


def main():
    try:
        request = json.loads(sys.stdin.read(1_000_000))
        before = request["state"]
        after = apply_action(before, request["action_type"], request["target_id"], request["reference"])
        print(json.dumps({"ok": True, "before": before, "after": after}))
        return 0
    except (ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
