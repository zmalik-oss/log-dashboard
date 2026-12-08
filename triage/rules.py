"""Security and reliability "triggers".

Each rule says what a matching line means, how severe it is on its own (0-100) and which
category it belongs to. Categories drive incident grouping and escalation in engine.py:
lines in a security category are grouped by source IP (so 300 failed passwords from one
address become one brute-force incident), everything else is grouped by message template.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

CRITICAL, HIGH, MEDIUM, LOW = 90, 70, 45, 20


@dataclass
class Rule:
    rid: str
    category: str
    points: int
    pattern: re.Pattern
    reason: str


def R(rid, category, points, pattern, reason):
    return Rule(rid, category, points, re.compile(pattern, re.I), reason)


RULES = [
    # ---------------- authentication (SSH, PAM, Windows logon, web auth)
    R("ssh_breakin", "auth_attack", HIGH, r"POSSIBLE BREAK-IN ATTEMPT", "SSH reports a possible break-in attempt (reverse DNS mismatch)"),
    R("auth_fail", "auth_fail", LOW + 5,
      r"Failed password|authentication failure|Invalid user|illegal user|Failed (?:publickey|keyboard-interactive)|"
      r"FAILED (?:SU|LOGIN)\b|Login incorrect|EventID 4625\b|EventID 4771\b|EventID 4776\b.*0xC000006A|"
      r"An account failed to log on|maximum authentication attempts|Too many authentication failures|"
      r"error: PAM: Authentication|BAD PASSWORD|check pass; user unknown|incorrect password",
      "Failed login attempt"),
    R("auth_root_fail", "auth_fail", MEDIUM - 10,
      r"Failed password for root|authentication failure.*user=root|FAILED SU.*root|Invalid user (?:admin|administrator|oracle|test|ubuntu|pi)\b",
      "Failed login targeting a privileged or default account"),
    R("auth_success", "auth_success", LOW,
      r"Accepted (?:password|publickey|keyboard-interactive)|session opened for user|EventID 4624\b|An account was successfully logged on|"
      r"New session \d+ of user|Successful su for", "Successful login / session opened"),
    R("auth_root_success", "auth_success", MEDIUM - 5,
      r"^(?!\S*cron)(?:.*?)(?:Accepted \S+ for root|session opened for user root|Successful su for root|EventID 4672\b)",
      "Root / administrator session opened"),
    R("account_lockout", "auth_attack", HIGH, r"EventID 4740\b|account (?:was )?locked|pam_tally|faillock", "Account locked out after failures"),

    # ---------------- privilege and account changes
    R("sudo", "privilege", LOW + 5, r"sudo(?:\[\d+\])?:.*COMMAND=|\bsudo:\s", "sudo command executed"),
    R("sudo_fail", "privilege", MEDIUM + 5, r"sudo.*(?:incorrect password attempts|NOT in sudoers|authentication failure)",
      "Failed or unauthorised sudo attempt"),
    R("account_change", "account_change", MEDIUM + 10,
      r"useradd|new user:|userdel|delete user|usermod|groupadd|new group|passwd.*changed|password changed for|chpasswd|"
      r"EventID 47(?:20|22|23|24|26|38)\b|A user account was (?:created|enabled|changed|deleted)",
      "User account created, deleted or modified"),
    R("admin_group", "account_change", HIGH,
      r"add(?:ed)? .* to group '?(?:sudo|wheel|admin|root)|EventID 4(?:728|732|756)\b|member was added to a security-enabled",
      "Account added to an administrator group"),

    # ---------------- defence evasion / persistence (Windows + Linux)
    R("log_cleared", "tampering", CRITICAL, r"EventID 1102\b|EventID 104\b.*clear|audit log was cleared|log file was cleared|history -c",
      "Security log was cleared"),
    R("audit_off", "tampering", HIGH, r"auditd.*(?:stop|shut ?down)|audit_enabled=0|EventID 4719\b|firewall.*(?:disabled|stopped)|setenforce 0|SELinux.*disabled",
      "Auditing, firewall or SELinux turned off"),
    R("service_install", "persistence", MEDIUM + 10, r"EventID 7045\b|EventID 4697\b|A service was installed|new service installed",
      "New service installed"),
    R("sched_task", "persistence", MEDIUM, r"EventID 4698\b|scheduled task was created|crontab.*(?:REPLACE|BEGIN EDIT)|\(root\) REPLACE",
      "Scheduled task / crontab created or replaced"),
    R("suspicious_cmd", "execution", HIGH,
      r"powershell.*-(?:enc|encodedcommand|nop|w hidden)|mimikatz|\bnc(?:at)? -[le]|/dev/tcp/|base64 -d\s*\||wget .*\|\s*(?:ba)?sh|curl .*\|\s*(?:ba)?sh|"
      r"chmod \+x /tmp|certutil.*-urlcache|rundll32.*javascript", "Command line typical of attacker tooling"),

    # ---------------- network / firewall / proxy
    R("fw_block", "network", LOW + 5, r"\bUFW BLOCK\b|iptables.*DROP|\bDENY\b.*SRC=|Connection refused|connection reset by peer|refused connect from",
      "Blocked or refused network connection"),
    R("port_scan", "network", HIGH, r"port ?scan|\bnmap\b|\bmasscan\b|SYN flood|possible SYN flooding", "Port scan / flood indicator"),
    R("dns_mismatch", "network", MEDIUM - 10, r"reverse mapping checking getaddrinfo|Address \S+ maps to \S+, but this does not map back",
      "Reverse DNS does not match (common with scanners)"),
    R("conn_closed_preauth", "auth_fail", LOW, r"\[preauth\]|Did not receive identification string|Connection closed by .* port \d+",
      "Connection dropped before authentication (scanner behaviour)"),

    # ---------------- web attacks (access logs)
    R("web_attack", "web_attack", HIGH,
      r"(?:\.\./|%2e%2e%2f|/etc/passwd|/proc/self|union(?:\s|%20|\+)+select|<script|%3Cscript|\bcmd\.exe\b|/bin/sh|\$\{jndi:|"
      r"xp_cmdshell|' or '1'='1|%27%20or%20)", "Web request contains an exploit / injection pattern"),
    R("web_probe", "web_scan", MEDIUM - 10,
      r"(?:GET|POST|HEAD) \S*(?:wp-login|xmlrpc\.php|phpmyadmin|/\.env|/\.git|/admin|/manager/html|/cgi-bin/|\.php\b|/HNAP1|/boaform)",
      "Request for a commonly-probed admin / exploit path"),
    R("web_4xx", "web_scan", LOW - 5, r"-> 4(?:0[0-9]|1[0-9]|2[0-9])$", "HTTP client error (4xx)"),
    R("web_5xx", "availability", MEDIUM - 5, r"-> 5\d\d$", "HTTP server error (5xx)"),

    # ---------------- system health / availability
    R("kernel_panic", "system_failure", CRITICAL, r"kernel panic|Oops:|BUG: unable to handle|general protection fault|machine check(?! architecture| reporting)|MCE: .*(?:error|hardware)|Bugcheck|BSOD|blue ?screen",
      "Kernel panic / hardware fault"),
    R("oom", "system_failure", HIGH, r"Out of memory|oom-killer|OOM killer|Killed process|java\.lang\.OutOfMemoryError|cannot allocate memory",
      "Out of memory - processes being killed"),
    R("segfault", "system_failure", HIGH - 5, r"segfault|segmentation fault|core dumped|SIGSEGV|stack overflow|double free", "Process crashed"),
    R("disk", "system_failure", HIGH - 5,
      r"No space left on device|disk (?:full|failure)|I/O error|EXT[34]-fs error|filesystem.*read-only|Remounting filesystem read-only|bad sector|SMART.*fail",
      "Disk / filesystem failure"),
    R("hw_fail", "system_failure", HIGH - 5,
      r"parity error(?!.*corrected)|uncorrectable|ECC error|hardware error|temperature.*(?:critical|above threshold)|fan failure|power supply.*fail|"
      r"state_change\.unavailable|link (?:is )?down|NIC.*down", "Hardware / node failure"),
    R("hw_corrected", "system_health", LOW, r"error corrected|corrected error|correctable", "Hardware error that was automatically corrected"),
    R("service_fail", "availability", MEDIUM + 5,
      r"(?:service|unit|daemon) .*(?:failed|crashed|died|exited with error)|Failed to start|entered failed state|"
      r"shutting down|terminated unexpectedly|EventID (?:7031|7034)\b|\bwatchdog\b.*(?:timeout|reset|fired|expired)|not responding|heartbeat (?:lost|timeout)",
      "Service failed, crashed or stopped"),
    R("cluster_fail", "availability", MEDIUM + 5,
      r"lost (?:connection|leader)|leader election|Connection to .* lost|node .* (?:dead|lost|unreachable)|split.?brain|quorum (?:lost|not (?:formed|available))|Exception in thread|"
      r"Container killed|Task attempt .* failed|Lost executor|ExecutorLostFailure|Shutdown hook called after|Too many (?:open files|fetch-failures)",
      "Distributed system component failed or lost"),
    R("exception", "app_error", MEDIUM - 5, r"(?-i:[A-Z]\w*Exception\b|Exception\b)|\bexception (?:in|while|caused|occurred)|exception:|Unexpected exception|Got exception|Traceback \(most recent call last\)|\bat [a-z]+\.[\w.$]+\([\w]+\.java:\d+\)|panic:|FATAL", "Application exception / stack trace"),
    R("timeout", "app_error", LOW + 10, r"timed? ?out|timeout|deadline exceeded", "Operation timed out"),
    R("perm_denied", "access", LOW + 10, r"permission denied|access denied|forbidden|not authori[sz]ed|unauthori[sz]ed|EventID 4656\b.*failure|operation not permitted",
      "Access denied"),
    R("generic_fail", "app_error", LOW, r"\b(?:fail(?:ed|ure)?|error|cannot|could not|unable to|refused|denied|abort(?:ed)?|corrupt(?:ed|ion)?)\b",
      "Error / failure wording"),
]

LEVEL_POINTS = {
    "EMERG": 80, "EMERGENCY": 80, "PANIC": 80, "ALERT": 75, "FATAL": 70, "CRIT": 65, "CRITICAL": 65, "FAILURE": 60,
    "SEVERE": 55, "F": 70, "ERROR": 40, "ERR": 40, "E": 40, "WARNING": 20, "WARN": 20, "W": 20,
    "NOTICE": 5, "INFO": 0, "I": 0, "DEBUG": 0, "D": 0, "TRACE": 0, "V": 0,
}

SECURITY_CATEGORIES = {"auth_attack", "auth_fail", "auth_success", "privilege", "account_change", "tampering",
                       "persistence", "execution", "network", "web_attack", "web_scan", "access"}


def level_points(level) -> int:
    if not isinstance(level, str):
        return 0
    return LEVEL_POINTS.get(level.strip().upper(), 0)


def match_rules(text: str):
    """All rules that match; returned strongest first."""
    hits = [r for r in RULES if r.pattern.search(text)]
    hits.sort(key=lambda r: -r.points)
    return hits
