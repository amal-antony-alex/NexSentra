from datetime import datetime, timezone


def execute_phishing_playbook(alert: dict) -> dict:
    return {
        "playbook_name": "Phishing Email Investigation",
        "execution_status": "simulated",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "steps": [
            {"step": 1, "action": "Extract sender, URLs, and attachment hashes from event data", "status": "completed"},
            {"step": 2, "action": "Enrich extracted URLs and file hashes", "status": "completed"},
            {"step": 3, "action": "Search for related reports and affected users", "status": "simulated"},
            {"step": 4, "action": "Recommend message quarantine after analyst approval", "status": "simulated"},
        ],
    }
