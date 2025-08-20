from seccheck.core.models import Finding
"""
- read /etc/passwd safely
- ignore blank and commented lines
- split colon separated files into a small dict per user
- make uid/gid integers so we can compare later
- never crash the program if one line is different
"""
def _read_passwd() -> list[dict]:
    """
    - read /etc/passwd and return a list of user records
    - each record is going to be a dict: 
        - {"name": str, "uid": int, "gid": int, "gecos": str, "home": str, "shell": str}
    - if we cannot read file, return empty list of users
    """
    rows: list[dict] = []

    try:
        with open("/etc/passwd", "r") as f:
            for raw in f:
                line = raw.strip()

                # ignore lines that are comments or lines that are blank
                if not line or line.startswith("#"):
                    continue

                # we know lines in this file look like -> "name:x:UID:GID:comment:home:shell\n"
                # remove the newline char at the end and split all the values by colon
                parts = line.split(":")
                if len(parts) != 7:
              
                    # if the line is malformed, skip it and do not crash
                    continue
                
                # "name:x:UID:GID:comment:home:shell = parts[]"
                name, pw, uid, gid, gecos, home, shell = parts

                try: 
                    uid_i = int(uid)
                    gid_i = int(gid)
                except ValueError:
                    # if uid/gid are not numbers, skip this line
                    continue

                rows.append({
                    "name": name,
                    "uid": uid_i,
                    "gid": gid_i,
                    "gecos": gecos,
                    "home": home,
                    "shell": shell,
                })
                
    except Exception:
        return []
    
    return rows

def check_no_extra_uid0_accounts():
    """
    - get all users from /etc/passwd
    - collect every account with uid == 0 (this means account has root power)
    - if only 'root' is present -> PASS
    - if any other account shows up with uid 0 -> FAIL

    RULES:
    - PASS -> excatly one uid 0 user, an it is 'root'
    - FAIL -> any additional uid 0 users besides 'root'
    - WARN -> we could not read /etc/passwd (cannot judge file)
    """

    users = _read_passwd()

    # if we cannot read file, warn instead of crash
    if not users: 
        return Finding(
            
            id =        "ACC-001", 
            title =     "No extra UID 0 accounts",
            severity =  "HIGH", 
            status =    "WARN", 
            evidence = {"error": "could not read /etc/passwd or file was empty."},
            remediation = [
                        "Ensure the scanner has permission to read /etc/passwd",
                        "Verify the system provides a valid /etc/passwd file."
                        ],
            rationale = "Without /etc/passwd, we cannot verify whether extra UID 0 accounts exist.",
            category =  "Accounts",
        )
    # create a 'filtered' list only including users records where uid == 0
    uid0_users = []
    for u in users: 
        if u["uid"] == 0:
            uid0_users.append(u) # [{"name": "root", "name": "rescue"}]


    # create a 'filtered' list that only stores names that were in the uid0 list
    names = []
    for u in uid0_users: 
        names.append(u["name"]) # ["root", "rescue"]
    
    if names == ["root"]:
        status = "PASS"
    else: 
        # if there is extra uid0 users, FAIL
        status = "FAIL"
    
    evidence = {}
    evidence_list = []
    for u in uid0_users:
        entry = {"user": u["name"], "shell": u["shell"]} #  {
                                                         #    "uid0_users": [
        evidence_list.append(entry)                      #    {"user": "root", "shell": "/bin/bash"},
                                                         #    {"user": "rescue", "shell": "/bin/sh"}
    evidence["uid0_users"] = evidence_list               #  ]}
    
    return Finding(
        id =        "ACC-001",
        title =     "No extra UID 0 accounts",
        severity =  "HIGH", 
        status =    status,
        evidence =  evidence, 
        remediation = [
                    "Change non-root UID 0 accounts to non-zero UID or remove them.", 
                    "Audit why these accounts exist; if for recovery purposes, ensure they are locked and not usable.",
                    "Prefer privilege escalation via sudo for auditability instead of multiple UID 0 accounts."
                    ],
        rationale = "UID 0 bypasses normal permission checks; additional UID 0 accounts expand attack surface.",
        category =  "Accounts",
    )
# 'tag' the function so the runner can discover it via 'include': ["ACC-*"]
check_no_extra_uid0_accounts.RULE_ID = "ACC-001"