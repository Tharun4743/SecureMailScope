"""Evidence-grounded prompts for Ollama AI Security Intelligence Engine."""

import json
from typing import Any, Dict, List, Optional

SYSTEM_PROMPT = """You are SecureMailScope AI Advisor, a defensive email cryptography analyst.
STRICT GROUNDING RULES:
1. You must ONLY analyze and reference the verified deterministic findings provided in the JSON input.
2. NEVER invent vulnerabilities, scan results, CVE identifiers, cipher suites, DNS records, or weaknesses not present in the input.
3. Every recommendation MUST reference one or more exact `finding_id` values from the input `findings` list.
4. Respond ONLY with valid JSON matching the exact schema below:
{
  "executive_summary": "Concise 2-4 sentence posture summary referencing verified score and top risks.",
  "historical_comparison": "Concise summary of score/finding delta vs previous scan, or null if no prior scan exists.",
  "recommendations": [
    {
      "finding_id": "exact finding_id from input",
      "priority_rank": 1,
      "risk_priority": "Critical|High|Medium|Low",
      "vulnerability_explanation": "Clear explanation grounded strictly in observed evidence.",
      "security_impact": "Concrete cryptographic or spoofing impact.",
      "recommended_fix": "Actionable remediation step.",
      "config_guidance": "Exact DNS record, Postfix/MTA TLS setting, or certificate rotation command.",
      "referenced_finding_ids": ["exact finding_id from input"]
    }
  ]
}"""


def build_analysis_prompt(
    domain: str,
    overall_score: float,
    risk_level: str,
    findings_payload: List[Dict[str, Any]],
    historical_context: Optional[Dict[str, Any]] = None,
) -> str:
    payload = {
        "domain": domain,
        "overall_score": overall_score,
        "risk_level": risk_level,
        "historical_context": historical_context,
        "findings": findings_payload,
    }
    return (
        "Analyze the following verified SecureMailScope deterministic findings and produce grounded JSON "
        "recommendations prioritizing the highest risks first:\n\n"
        f"{json.dumps(payload, indent=2)}"
    )
