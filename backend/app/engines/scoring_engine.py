"""Module F: Transparent, Reproducible Cryptographic Security Scoring Engine."""

from typing import Any, Dict, List, Optional

from app.analyzers.base import ModuleAssessmentDraft
from app.schemas.common import ModuleName

CATEGORY_WEIGHTS: Dict[str, float] = {
    ModuleName.SPF.value: 0.15,
    ModuleName.DKIM.value: 0.20,
    ModuleName.DMARC.value: 0.20,
    ModuleName.TLS.value: 0.20,
    ModuleName.CRYPTO.value: 0.25,
}

DOCUMENTED_SCORING_RULES: List[Dict[str, Any]] = [
    {
        "category": "SPF",
        "weight_percent": 15,
        "rules": [
            "Starts at 100.0; Missing SPF (-75), '+all' (-70), Multiple SPF (-45), '?all' (-35), Syntax error (-35), >10 lookups (-35), Cycle (-35), Missing 'all' (-25), Deprecated 'ptr' (-12), '~all' (-10), >=8 lookups (-5).",
        ],
    },
    {
        "category": "DKIM",
        "weight_percent": 20,
        "rules": [
            "Starts at 100.0; RSA <1024-bit (-65), Malformed key (-45), RSA 1024-bit (-40), Missing user-provided selector (-35), SHA-1 restriction (-35), Testing mode t=y (-15), Revoked key (-5). Undiscovered common selectors mark status NOT TESTED without awarding pass credit.",
        ],
    },
    {
        "category": "DMARC",
        "weight_percent": 20,
        "rules": [
            "Starts at 100.0; Missing DMARC (-85), Multiple DMARC (-50), Monitoring-only p=none (-45), Syntax error (-45), Partial pct<100 (-15), Subdomain sp=none (-15), Missing RUA (-12), p=quarantine (-10), Invalid RUA URI (-8), Relaxed alignment (-3).",
        ],
    },
    {
        "category": "TLS",
        "weight_percent": 20,
        "rules": [
            "Starts at 100.0; No STARTTLS (-60), SSRF internal MX (-40), Deprecated TLS 1.0/1.1 negotiated (-35), Weak cipher (-25), Legacy TLS accepted (-15), Missing MTA-STS (-15), MTA-STS redirect/error/none (-12), MTA-STS MX mismatch (-10), Missing TLS-RPT (-5). Port 25 blocked marks SMTP probe NOT TESTED.",
        ],
    },
    {
        "category": "Cryptographic & Certificates",
        "weight_percent": 25,
        "rules": [
            "Combines Module D (60%) and Module C Certificates (40%) when both are evaluated; starts at 100.0. Expired cert (-55), RSA <1024 (-60), Deprecated hash (-45), Broken cipher (-45), Self-signed/invalid chain/hostname mismatch (-35), RSA 1024/DSA/weak ECC (-35 to -40), Obsolete TLS (-25), No PFS (-15), Expiring <=30d (-12).",
        ],
    },
]


class ScoringEngine:
    """Calculates transparent weighted posture scores from deterministic assessment modules."""

    def compute_scores(self, modules: Dict[str, ModuleAssessmentDraft]) -> Dict[str, Any]:
        module_weights_applied: Dict[str, float] = {}
        module_weighted_scores: Dict[str, Optional[float]] = {}

        # Derive consolidated Cryptographic category score (combining Crypto + Certificates)
        crypto_mod = modules.get(ModuleName.CRYPTO.value)
        cert_mod = modules.get(ModuleName.CERTIFICATES.value)

        crypto_category_score: Optional[float] = None
        if crypto_mod and crypto_mod.raw_score is not None and cert_mod and cert_mod.raw_score is not None:
            crypto_category_score = round(0.60 * crypto_mod.raw_score + 0.40 * cert_mod.raw_score, 2)
        elif crypto_mod and crypto_mod.raw_score is not None:
            crypto_category_score = crypto_mod.raw_score
        elif cert_mod and cert_mod.raw_score is not None:
            crypto_category_score = cert_mod.raw_score

        evaluated_weight_sum = 0.0
        weighted_score_sum = 0.0
        untested_categories: List[str] = []

        category_raw_map: Dict[str, Optional[float]] = {
            ModuleName.SPF.value: modules[ModuleName.SPF.value].raw_score if ModuleName.SPF.value in modules else None,
            ModuleName.DKIM.value: modules[ModuleName.DKIM.value].raw_score if ModuleName.DKIM.value in modules else None,
            ModuleName.DMARC.value: modules[ModuleName.DMARC.value].raw_score if ModuleName.DMARC.value in modules else None,
            ModuleName.TLS.value: modules[ModuleName.TLS.value].raw_score if ModuleName.TLS.value in modules else None,
            ModuleName.CRYPTO.value: crypto_category_score,
        }

        for cat, weight in CATEGORY_WEIGHTS.items():
            raw = category_raw_map.get(cat)
            module_weights_applied[cat] = weight
            if raw is None:
                untested_categories.append(cat)
                module_weighted_scores[cat] = None
            else:
                contrib = round(raw * weight, 2)
                module_weighted_scores[cat] = contrib
                weighted_score_sum += raw * weight
                evaluated_weight_sum += weight

        # Certificates sub-module tracked separately with 0 independent extra weight (rolled into 25% Crypto)
        module_weights_applied[ModuleName.CERTIFICATES.value] = 0.0
        module_weighted_scores[ModuleName.CERTIFICATES.value] = (
            cert_mod.raw_score if cert_mod else None
        )

        if evaluated_weight_sum > 0:
            # Normalize over tested categories so unavailable checks never inflate or artificially zero out
            overall_score = round(weighted_score_sum / evaluated_weight_sum, 2)
        else:
            overall_score = 0.0

        coverage_percent = round(evaluated_weight_sum * 100.0, 1)

        return {
            "overall_score": overall_score,
            "coverage_percent": coverage_percent,
            "evaluated_weight_sum": round(evaluated_weight_sum, 4),
            "untested_categories": untested_categories,
            "category_weights": module_weights_applied,
            "module_weighted_scores": module_weighted_scores,
            "category_raw_scores": category_raw_map,
            "methodology": {
                "weights": {k: int(v * 100) for k, v in CATEGORY_WEIGHTS.items()},
                "normalization": (
                    "Overall score is normalized across categories with verified telemetry. "
                    "Categories marked UNKNOWN or NOT TESTED are excluded from pass credit."
                ),
                "coverage_percent": coverage_percent,
                "untested_categories": untested_categories,
                "rules": DOCUMENTED_SCORING_RULES,
            },
        }
