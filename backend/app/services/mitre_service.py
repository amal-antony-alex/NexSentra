"""Curated ATT&CK mappings for the event classes this demo can detect."""

ATTACK_MAPPINGS = {
    "brute_force": [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}],
    "suspicious_login": [{"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"}],
    "malware_detected": [{"id": "T1204.002", "name": "Malicious File", "tactic": "Execution"}],
    "ransomware_detected": [{"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"}],
    "phishing_detected": [{"id": "T1566", "name": "Phishing", "tactic": "Initial Access"}],
    "port_scan": [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"}],
    "data_exfiltration": [{"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"}],
    "privilege_escalation": [{"id": "TA0004", "name": "Privilege Escalation", "tactic": "Privilege Escalation"}],
}


def map_event_to_mitre(event_type: str) -> list[dict]:
    """Return candidate ATT&CK techniques; mappings require analyst validation."""
    return [
        {
            **item,
            "url": f"https://attack.mitre.org/{'tactics' if item['id'].startswith('TA') else 'techniques'}/{item['id'].replace('.', '/')}/",
        }
        for item in ATTACK_MAPPINGS.get(event_type, [])
    ]
