from datetime import datetime, timezone


def execute_malicious_ip_playbook(alert: dict) -> dict:
    ip = alert.get("source_ip") or alert.get("destination_ip")
    steps = [
        {"step": 1, "action": "Investigate network indicator and event context", "status": "completed"},
        {"step": 2, "action": f"Review IP reputation for {ip}" if ip else "Review IP reputation", "status": "completed" if ip else "skipped", "reason": None if ip else "No IP address was present"},
        {"step": 3, "action": "Recommend firewall block after analyst approval", "status": "simulated"},
    ]
    return {
        "playbook_name": "Malicious IP Investigation and Response",
        "execution_status": "simulated",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "steps": steps,
    }
