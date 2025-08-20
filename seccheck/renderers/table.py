from rich.table import Table
from rich.console import Console

def render(result, fail_on: str | None = None) -> int:
    
    severity_rank = {"LOW": 0, "MED": 1, "HIGH": 2, "CRITICAL": 3}

    table = Table(title = f"seccheck: {result.host} (profile: {result.profile})")

    table.add_column("RULE ID")
    table.add_column("SEV")
    table.add_column("STATUS")
    table.add_column("TITLE")
    table.add_column("EVIDENCE", overflow="fold")
    
    for f in result.findings:
        evidence_str = ", ".join("f{k} = {v}" for k, v in (f.evidence or {}).items())
        table.add_row(f.id, f.severity, f.status, f.title, evidence_str)

    Console().print(table)

    if not fail_on:
        return 0
    
    threshold = severity_rank[fail_on.upper()]

    for f in result.findings:
        if f.status == "FAIL" and severity_rank[f.severity] >= threshold:
            return 1
        
    return 0