from dataclasses import dataclass, field, asdict
from typing import List, Literal, Dict, Any

Severity = Literal["LOW", "MED", "HIGH", "CRITICAL"]
Status = Literal["PASS", "FAIL", "WARN", "SKIP"]

@dataclass
# This class represents the outcome of single security rule/check
class Finding:

    """
    id:             identifer for the rule (e.g., "SSH-001")
    title:          human-readable name (e.g., "Disable SSH Password Auth")
    severity:       the potential impact of this misconfiguration (LOW/MED/HIGH/CRITICAL)
    status:         what we observered on this host (PASS/FAIL/WARN/SKIP)
    evidence:       concrete facts that we saw (key:value; safe to print:report)
    remediation:    step-by-step guidance to fix the misconfiguration
    rationale:      why the rule matters 
    category:       logical group (e.g., "SSH", "Accounts", "Sysctls") for reports
    """

    id: str
    title: str
    severity: Severity
    status: Status
    evidence: Dict[str, Any] = field(default_factory=dict) # field() used to set defaults ; use dict since evidence is mapped to a fact
    remediation: List[str, Any] = field(default_factory=List) # field() used to set defaults ; use list since remediation is a list of steps
    rationale: str | None = None # rationale can either be None or str ; why this matters
    category: str | None = None # category can either be None or str ; where this lands

    def to_dict(self) -> Dict[str, Any]:
        # convert to dictionary for JSON/HTML renderers
        # use asdict() for nested dataclasses
        return asdict(self)
    
@dataclass   
# This class will represent the result of running many rules against a single host
class ScanResult: 
    
    host: str
    profile: str
    findings: List[Finding] = field(default_factory=List)

    def summary(self) -> Dict[str, int]:
        tallies = {"PASS": 0, "FAIL": 0, "WARN": 0, "SKIP": 0}
        # findings is a list of objects, for every finding object in findings, update the status value of this findings object
        for finding in self.findings: 
            tallies[finding.status] += 1
        return tallies

