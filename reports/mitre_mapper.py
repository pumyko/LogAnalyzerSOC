from typing import Any

_REGISTRY: dict[str, dict[str, Any]] = {
    "brute_force": {
        "technique_id": "T1110",
        "technique": "Brute Force",
        "tactic": "Credential Access",
        "attack_stage": "initial_access",
        "recommendations": [
            "Block source IP at firewall",
            "Enable account lockout policy",
            "Enable MFA for SSH / web login",
            "Review auth.log for successful logins after failures",
        ],
    },
    "brute_force_low_volume_high_risk": {
        "technique_id": "T1110.001",
        "technique": "Password Guessing",
        "tactic": "Credential Access",
        "attack_stage": "initial_access",
        "recommendations": [
            "Block source IP — high risk score despite low volume",
            "Check for credential stuffing lists",
            "Enable MFA",
        ],
    },
    "web_scanning": {
        "technique_id": "T1595.002",
        "technique": "Vulnerability Scanning",
        "tactic": "Reconnaissance",
        "attack_stage": "recon",
        "recommendations": [
            "Rate-limit or block source IP",
            "Review scanned URIs for exposed endpoints",
            "Enable WAF rules for scanning patterns",
        ],
    },
    "anomalous_foreign_auth": {
        "technique_id": "T1078",
        "technique": "Valid Accounts",
        "tactic": "Defense Evasion / Persistence",
        "attack_stage": "initial_access",
        "recommendations": [
            "Block foreign source IP",
            "Verify if account was compromised",
            "Enforce geo-based access controls",
        ],
    },
    "high_risk_external_access": {
        "technique_id": "T1190",
        "technique": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "attack_stage": "initial_access",
        "recommendations": [
            "Investigate traffic from this IP",
            "Check application logs for exploitation attempts",
            "Apply rate limiting",
        ],
    },
    "recon_to_auth": {
        "technique_id": "T1595 → T1110",
        "technique": "Scanning → Brute Force",
        "tactic": "Reconnaissance → Credential Access",
        "attack_stage": "initial_access",
        "recommendations": [
            "Block IP — attack chain detected",
            "Check for successful auth after brute force",
            "Review all requests from this IP in last 60 minutes",
        ],
    },
    "recon_to_exploitation": {
        "technique_id": "T1595 → T1190",
        "technique": "Scanning → Exploitation",
        "tactic": "Reconnaissance → Initial Access",
        "attack_stage": "exploitation",
        "recommendations": [
            "Immediate IP block",
            "Check for backdoors or webshells",
            "Review 5xx errors for exploitation signs",
        ],
    },
}

_UNKNOWN = {
    "technique_id": "T0000",
    "technique": "Unknown",
    "tactic": "Unknown",
    "attack_stage": "unknown",
    "recommendations": ["Investigate manually"],
}


class MitreMapper:
    def map_alert(self, rule_name: str) -> dict[str, Any]:
        return dict(_REGISTRY.get(rule_name, _UNKNOWN))

    def map_chain(self, chain_type: str) -> dict[str, Any]:
        return dict(_REGISTRY.get(chain_type, _UNKNOWN))

    def enrich_incident(self, incident: dict) -> dict:
        enriched = dict(incident)
        entries = []

        for alert in incident.get("alerts", []):
            rule = alert.get("rule", "")
            entry = self.map_alert(rule)
            entry["rule"] = rule
            entry["source_ip"] = alert.get("source_ip", "")
            entries.append(entry)

        for chain in incident.get("attack_chains", []):
            chain_type = chain.get("chain_type", "")
            entry = self.map_chain(chain_type)
            entry["chain_type"] = chain_type
            entry["source_ip"] = chain.get("source_ip", "")
            entries.append(entry)

        seen = set()
        unique = []
        for e in entries:
            key = f"{e.get('technique_id','')}|{e.get('source_ip','')}"
            if key in seen:
                continue
            seen.add(key)
            unique.append(e)

        enriched["mitre"] = unique
        return enriched