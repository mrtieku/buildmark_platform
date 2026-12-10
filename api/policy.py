"""Visibility policy. The regex list is an ADVISORY screen, not a guarantee: every public post still needs a human approval.

Rule 1: the public site reads ONLY fields named in the whitelist (see main.public_profile).
Rule 2: free text matching a FORBIDDEN pattern is blocked from the public queue (easy to evade, so humans decide).
Rule 3: public content needs legal clearance (Act 929 hold) and Lead Founder approval before publication.
"""
import re

NUM_WORDS = r"(one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|fourteen|fifteen|twenty|thirty|fifty|hundred|thousand|million)"
FORBIDDEN_PATTERNS = [
    r"GH[S₵C]\s?[\d,]+",
    r"[₵¢]\s?[\d,]+",
    r"\b\d[\d,]*(\.\d+)?\s?(%|percent|per\s?cent)",
    r"\b" + NUM_WORDS + r"[- ]?(\w+\s)?(percent|per\s?cent)\b",
    r"\b" + NUM_WORDS + r"\s+(thousand\s+)?(cedis|ghana cedis)\b",
    r"\b\d[\d,]*\s?(cedis|ghana cedis)\b",
    r"\b(return|yield|coupon|interest|profit share|dividend|multiply)s?\b",
    r"\b(invest|investing|contribute|subscribe|buy|join the programme|sign up|apply to invest)\b",
    r"\b(price|per unit|NAV|net asset value)\b",
    r"\b(salary|premium|elite pool|director'?s fee|levy|levies|equity pool|70\s?%)\b",
    r"\b(guarantee|guaranteed|risk[- ]free)\b",
    r"\b(Profit Share Note|PSN|BSIN|Board Seat Investment Note)\b",
]

ROLE_ACCESS = {
    "lead_founder": {"summary", "cap_table", "finance", "governance", "compliance", "documents", "deals", "agents", "approvals", "publish", "audit"},
    "finance_director": {"summary", "cap_table", "finance", "compliance", "documents", "agents"},
    "chief_of_staff": {"summary", "governance", "compliance", "documents", "agents", "approvals"},
    "director": {"summary", "governance", "compliance", "documents", "agents"},
    "founder": {"summary", "documents_founder"},
}

def forbidden_hits(text):
    return [p for p in FORBIDDEN_PATTERNS if re.search(p, text, flags=re.I)]

def is_publishable(text):
    return not forbidden_hits(text)

def can(role, area):
    return area in ROLE_ACCESS.get(role, set())

def js_array():
    """The same patterns as a JavaScript array literal (used to keep the Command Centre in sync)."""
    return "[" + ",".join("/" + p.replace("/", "\\/") + "/i" for p in FORBIDDEN_PATTERNS) + "]"
