from seccheck.core.models import Finding

# _read_sshd_config(): intended to read {key:value} pairs from the config file
def _read_sshd_config() -> dict[str, str]:

    # cfg is a dictionary holding sshd_config file fields
    cfg: dict[str, str] = {}

    try: 
        with open ("/etc/ssh/sshd_config", "r") as f:
            for line in f: 

                # strip leading or trailing whitespace
                line = line.strip() 

                # ignore lines that are comments or lines that are blank
                if not line or line.startswith("#"):
                    continue
                
                # create parts list that stores each part of the string; (field:value)
                parts = line.split()
                if len(parts) >= 2:
                    # "PasswordAuthentication yes" -> {"PasswordAuthentication": "yes"}
                    cfg[parts[0]] = parts[1]

    except Exception:
        pass

    return cfg

def check_ssh_password_auth():

    # cfg is a dictionary holding sshd_config file fields
    cfg = _read_sshd_config()

    # if the field is missing completely, set severity to HIGH and WARN the user
    if not cfg:
        return Finding(
        id =        "SSH-001",
        title =     "Disable SSH password authentication.",
        severity =  "HIGH",
        status =    "WARN",
        evidence =  {"error": "could not read /etc/ssh/sshd_config"},
        remediation = [
                    "Ensure the scanner can read /etc/ssh/sshd_config.",
                    "Then set: PermitRootLogin no",
                    "Then restart the service: 'systemctl restart sshd'",
                    ],
        rationale = "Without the config, we can't verify the setting.",
        category =  "SSH",
        )

    # using 'PasswordAuthentication' as the key, capture its value
    raw = cfg.get("PasswordAuthentication")
    
    # if key is not present at all, WARN and set status to HIGH
    if raw is None:
        current = "WARN"
        status = "HIGH"

    # if the key is present, but the value is missing, treat as unsafe and set status to HIGH
    elif str(raw).strip() == "": 
        current = "missing"
        status = "HIGH"
    
    # if they key is present and the value is 'no'
    else:
        current = str(raw).strip().lower()
        status = "PASS" if current == "no" else "FAIL"

    return Finding(
        id =        "SSH-001",
        title =     "Disable SSH password authentication.",
        severity =  "HIGH",
        status =    status,
        evidence =  {"PasswordAuthentication": current},
        remediation = [
                    "Edit /etc/ssh/sshd_config and set: PasswordAuthentication no",
                    "Run: systemctl restart sshd"
                    ],
        rationale = "Password authentication is easy to brute-force; keys are stronger.",
        category =  "SSH",
    )
# 'tag' the function so the runner can discover it via 'include': ["SSH-*"]
check_ssh_password_auth.RULE_ID = "SSH-001"

def check_ssh_root_login():

    # cfg is a dictionary holding sshd_config file fields
    cfg = _read_sshd_config()

    # if the field is missing completely, set severity to HIGH and WARN the user
    if not cfg:
        return Finding(
            id =        "SSH-002",
            title =     "Disallow SSH root login",
            severity =  "HIGH",
            status =    "WARN",
            evidence =  {"error": "could not read /etc/ssh/sshd_config"},
            remediation = [
                        "Ensure the scanner can read /etc/ssh/sshd_config.",
                        "Then set: PermitRootLogin no (or 'prohibit-password' to allow key-only root login).",
                        "Then restart the service: 'systemctl restart sshd'",
            ],
            rationale = "Without the config, we can't verify the setting.",
            category =" SSH",
        )

    # using 'PermitRootLogin' as the key, capture its value
    raw = cfg.get("PermitRootLogin")

    # if key is not present at all, WARN and set status to FAIL
    if raw is None:
        current = "missing" 
        status = "FAIL"
    else:
        current = str(raw).strip().lower()
        # ok values: 
        # - no:                   root login completely disabled (best practice)
        # - prohibit-password:    root can use keys only, no passwords
        # - without-password      older name for the same idea above
        ok_values = {"no", "prohibit-password", "without-password"}
        status = "PASS" if current in ok_values else "FAIL"
        
    return Finding(
        id =        "SSH-002",
        title =     "Disallow SSH root login",
        severity =  "HIGH", 
        status =    status,
        evidence =  {"PermitRootLogin": current},
        remediation = [
                    "Edit /etc/ssh/sshd_config and set: PermitRootLogin no",
                    "Alternative (less strict): PermitRootLogin prohibit-password", 
                    "Then restart the service: 'systemctl restart sshd'"
        ],
        rationale = "Disabling root SSH reduces the blast radius and enforces least privilege.",
        category =  "SSH",
    )
# 'tag' the function so the runner can discover it via 'include': ["SSH-*"]
check_ssh_root_login.RULE_ID = "SSH-002"

def check_empty_pw_permitted():


    # cfg is a dictionary holding sshd_config file fields
    cfg = _read_sshd_config()

    # if the field is missing completely, set severity to HIGH and WARN the user
    if not cfg:
        return Finding(
            id =        "SSH-003",
            title =     "Disallow empty passwords (PermitEmptyPasswords)",
            severity =  "HIGH",
            status =    "WARN",
            evidence =  {"error": "could not read /etc/ssh/sshd_config"},
            remediation = [
                        "Ensure the scanner can read /etc/ssh/sshd_config.",
                        "Then set: PermitEmptyPasswords no",
                        "Then restart the service: 'systemctl restart sshd'",
                        ],
            rationale = "Without the config, we can't verify the setting. Empty passwords must be disabled.",
            category =  "SSH",
        )

    # using 'PermitEmptyPasswords' as the key, if value is empty...
    # current is missing and status is FAIL
    raw = cfg.get("PermitEmptyPasswords")
    if raw is None: 
        current = "missing"
        status = "FAIL" # prefer to fail on missing keys

    # if the value is empty, treat it as the unsafe value: yes
    elif str(raw).strip() == "":
        current = "empty"
        status = "FAIL"

    # if the value is not empty, check if it is "no"
    else:
        current = str(raw).strip().lower()
        status = "PASS" if current == "no" else "FAIL"


    return Finding(
        id =        "SSH-003",
        title =     "Check for empty passwords",
        severity =  "HIGH",
        status =    status,
        evidence =  {"PermitEmptyPasswords": current},
        remediation = [
                    "Edit /etc/ssh/sshd_config and set: PermitEmptyPasswords no",
                    "Then restart the service: 'systemctl restart sshd'"
                    ],
        rationale = "Empty passwords make logins trivially guessable. Disabling is a must.",
        category =  "SSH",
    )
# 'tag' the function so the runner can discover it via 'include': ["SSH-*"]
check_empty_pw_permitted.RULE_ID = "SSH-003"

def check_x11_forwarding():
    cfg = _read_sshd_config()

    # if the field is missing complete, set severity to HIGH and WARN the user
    if not cfg:
        return Finding(
            id =        "SSH-004",
            title =     "Disable X11 Forwarding.",
            severity =  "HIGH",
            status =    "WARN",
            evidence = {"error": "could not read /etc/ssh/sshd_config"},
            remediation = [
                        "Ensure the scanner can read /etc/ssh/sshd_config.",
                        "Then set: X11Forwarding no",
                        "Then restart the service: 'systemctl restart sshd'",
            ],
            rationale = "Without the config, we can't verify the setting",
            category =  "SSH",
        )
    
    # using 'X11Forwarding' as the key, capture its value
    raw = cfg.get("X11Forwarding")

    # if the key is not present at all, WARN the user and set severity to FAIL
    if raw is None: 
        status = "WARN"
        severity = "HIGH"

    # if the key is present, but the value is empty, WARN the user and set severity to FAIL
    elif str(raw).strip() == "":
        current = "empty"
        status = "FAIL"

    # if the key is present and the value is the safe value (no), PASS 
    else:
        current = str(raw).strip().lower()
        status = "PASS" if current == "no" else "FAIL"

    return Finding(
            id =        "SSH-004",
            title =     "Disable X11 Forwarding.",
            severity =  "MED",
            status =    status,
            evidence =  {"X11Forwarding": current},
            remediation = [
                        "Edit /etc/ssh/sshd_config and set X11Forwarding no",
                        "Then restart the service: 'systemctl restart sshd'",
            ],
            rationale = "Disabling X11 reduces exposure on headless servers.",
            category =  "SSH",
    )
# 'tag' the function so the runner can discover it via 'include': ["SSH-*"]
check_x11_forwarding.RULE_ID = "SSH-004"

RECOMMENDED_MAX_AUTH_TRIES = 4
def check_ssh_max_auth_tries():

    # cfg is a dictionary holding sshd_config file fields 
    cfg = _read_sshd_config()

    # if the field is missing complete, set severity to HIGH and WARN the user
    if not cfg:
        return Finding(
            id =        "SSH-005",
            title =     "Limit SSH authentication attempts (MaxAuthTries).",
            severity =  "HIGH",
            status =    "WARN",
            evidence =  {"error": "could not read /etc/ssh/sshd_config" },
            remediation = [
                        "Ensure the scanner can read /etc/ssh/sshd_config",
                        f"Then set: MaxAuthTries {RECOMMENDED_MAX_AUTH_TRIES}",
                        "Then restart the service: 'systemctl restart sshd'",
            ],
            rationale = "Lower MaxAuthTries to reduce brute-force window.",
            category =  "SSH",
        )
    
    raw = cfg.get("MaxAuthTries")

    # if the key is not present at all, WARN the user and set severity to FAIL 
    if raw is None: 
        current, status = "missing", "FAIL"

    # if the key is present, but the value is empty, WARN the user and set severity to FAIL    
    elif str(raw).strip == "":
        current, status = "empty", "FAIL"

    # if the key is present and the value is not the safe value (int), mark invalid & FAIL
    else:
        s = str(raw).strip()
        # if the value is not a digit, invalid - FAIL
        if not s.isdigit():
            current, status = "invalid", "FAIL"
        
        # if the key is present and the value is a safe value (int), mark as PASS, else FAIL
        else:
            n = int(s)
            current = s
            status = "PASS" if n <= RECOMMENDED_MAX_AUTH_TRIES else "FAIL"
# 'tag' the function so the runner can discover it via 'include': ["SSH-*"]
check_ssh_max_auth_tries.RULE_ID = "SSH-005"
    


    

    

