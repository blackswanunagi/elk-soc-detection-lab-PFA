"""
ESQL -> Email Alerting Script
-----------------------------
Dynamic ES|QL detection rule monitoring with:

1. Automatic retrieval of ES|QL rules from Kibana
2. Execution of ES|QL queries
3. Detection of newly returned events
4. TP/FP scoring before email notification
5. Email ONLY for events classified as True Positive
6. Persistent alert state
7. Support for old and new alert_state.json formats

Architecture:

Kibana
   |
   | ES|QL detection rules
   v
Elasticsearch _query API
   |
   | detected events
   v
New-event detection
   |
   v
TP/FP scoring
   |
   +---- FP ----> Suppress
   |
   +---- TP ----> Email
"""


# ============================================================
# IMPORTS
# ============================================================

import urllib3
urllib3.disable_warnings(
    urllib3.exceptions.InsecureRequestWarning
)

import os
import requests
import json
import hashlib
import smtplib

from email.mime.text import MIMEText
from pathlib import Path


# ============================================================
# CONFIGURATION
# ============================================================
# All settings come from environment variables (see .env.example).
# Never hard-code credentials in this file.


def load_dotenv():

    """
    Minimal .env loader (repo root or script folder).
    Existing environment variables take precedence.
    """

    for candidate in (
        Path(__file__).resolve().parent.parent / ".env",
        Path(__file__).resolve().parent / ".env",
    ):

        if not candidate.exists():
            continue

        for line in candidate.read_text(encoding="utf-8").splitlines():

            line = line.strip()

            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)

            os.environ.setdefault(key.strip(), value.strip())


load_dotenv()


def env_bool(name, default):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes")


# ------------------------------------------------------------
# Elasticsearch
# ------------------------------------------------------------

ES_URL = os.getenv("ES_URL", "https://localhost:9200") + "/_query"

ES_USER = os.getenv("ES_USER", "elastic")

ES_PASSWORD = os.getenv("ES_PASSWORD", "")

ES_VERIFY_SSL = env_bool("ES_VERIFY_SSL", True)


# ------------------------------------------------------------
# Kibana
# ------------------------------------------------------------

KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")

KIBANA_USER = os.getenv("KIBANA_USER", ES_USER)

KIBANA_PASSWORD = os.getenv("KIBANA_PASSWORD", ES_PASSWORD)

KIBANA_VERIFY_SSL = env_bool("KIBANA_VERIFY_SSL", True)


# ------------------------------------------------------------
# Rule filter
# ------------------------------------------------------------

# Empty = monitor every enabled ES|QL rule.
# Example: NAME_FILTER=PowerShell
NAME_FILTER = os.getenv("NAME_FILTER", "")


# ------------------------------------------------------------
# TP / FP configuration
# ------------------------------------------------------------

# Minimum score required to classify an event as TP.
TP_THRESHOLD = int(os.getenv("TP_THRESHOLD", "50"))


# ------------------------------------------------------------
# Email
# ------------------------------------------------------------

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")

SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))

SMTP_USER = os.getenv("SMTP_USER", "")

SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")

EMAIL_FROM = os.getenv("EMAIL_FROM", SMTP_USER)

EMAIL_TO = [
    address.strip()
    for address in os.getenv("EMAIL_TO", "").split(",")
    if address.strip()
]


# ------------------------------------------------------------
# Persistent state
# ------------------------------------------------------------

STATE_FILE = (
    Path(__file__).parent /
    "alert_state.json"
)


# ============================================================
# STATE MANAGEMENT
# ============================================================

def load_state():

    if STATE_FILE.exists():

        try:

            data = json.loads(
                STATE_FILE.read_text(
                    encoding="utf-8"
                )
            )

            if isinstance(data, dict):

                return data

        except Exception as e:

            print(
                f"WARNING: Could not read state file: {e}"
            )

    return {}


def save_state(state):

    try:

        STATE_FILE.write_text(
            json.dumps(
                state,
                indent=2,
                default=str
            ),
            encoding="utf-8"
        )

    except Exception as e:

        print(
            f"ERROR saving state file: {e}"
        )


def get_seen_hashes(state, rule_name):

    """
    Supports both:

    OLD:

        "Rule": [
            "hash1",
            "hash2"
        ]

    NEW:

        "Rule": {
            "hashes": [
                "hash1",
                "hash2"
            ]
        }
    """

    value = state.get(
        rule_name,
        []
    )


    # Old format

    if isinstance(value, list):

        return set(value)


    # New format

    if isinstance(value, dict):

        hashes = value.get(
            "hashes",
            []
        )

        if isinstance(hashes, list):

            return set(hashes)


    return set()


def set_seen_hashes(
    state,
    rule_name,
    hashes
):

    """
    Store state using a consistent format.
    """

    state[rule_name] = {

        "hashes": list(hashes)

    }


# ============================================================
# HASHING
# ============================================================

def row_hash(row):

    """
    Create a stable SHA256 hash
    from the complete ES|QL row.
    """

    normalized = json.dumps(

        row,

        sort_keys=True,

        default=str

    )


    return hashlib.sha256(

        normalized.encode("utf-8")

    ).hexdigest()


# ============================================================
# GENERIC FIELD HELPERS
# ============================================================

def get_value(row, *fields):

    """
    Return the first useful value from
    the supplied field names.
    """

    for field in fields:

        value = row.get(field)

        if value is not None:

            return str(value)

    return ""


def combined_text(row):

    """
    Combine important event fields into
    one searchable lowercase string.
    """

    fields = [

        "message",

        "process.name",

        "process.executable",

        "process.command_line",

        "process.command",

        "user.name",

        "source.ip",

        "destination.ip",

        "destination.port",

        "event.action",

        "event.code",

        "winlog.event_data",

        "winlog.event_data.CommandLine",

        "winlog.event_data.Image",

        "winlog.event_data.ParentImage",

        "winlog.event_data.TargetUserName",

        "winlog.event_data.IpAddress",

        "file.name",

        "file.path"

    ]


    values = []


    for field in fields:

        value = row.get(field)

        if value is not None:

            values.append(
                str(value)
            )


    return " ".join(
        values
    ).lower()


# ============================================================
# TP / FP SCORING
# ============================================================

def score_event(rule_name, row):

    """
    Calculate a suspiciousness score.

    The score combines:
      1. Detection-rule context
      2. Event content
      3. Suspicious tools/commands
      4. Suspicious paths
      5. Network indicators
      6. Process relationships

    >= TP_THRESHOLD -> True Positive
    <  TP_THRESHOLD -> False Positive
    """

    score = 0
    reasons = []

    rule = rule_name.lower()
    text = combined_text(row)

    command = get_value(
        row,
        "process.command_line",
        "process.command",
        "winlog.event_data.CommandLine",
        "message"
    ).lower()

    process = get_value(
        row,
        "process.name",
        "process.executable",
        "winlog.event_data.Image"
    ).lower()

    parent = get_value(
        row,
        "process.parent.name",
        "winlog.event_data.ParentImage"
    ).lower()

    source_ip = get_value(
        row,
        "source.ip",
        "winlog.event_data.IpAddress",
        "source.address"
    )

    destination_ip = get_value(
        row,
        "destination.ip"
    )

    destination_port = get_value(
        row,
        "destination.port"
    )

    event_code = get_value(
        row,
        "event.code",
        "winlog.event_id"
    )


    # ========================================================
    # 1. RULE-BASED BASE SCORES
    # ========================================================

    rule_scores = {

        "suspicious file download": 30,

        "powershell download activity": 30,

        "suspicious powershell arguments": 30,

        "suspicious powershell invocation": 30,

        "suspicious reverse shell command": 40,

        "windows event log clearing": 40,

        "security service stop or disable": 40,

        "ssh authorized key addition": 40,

        "administrator shell execution": 30,

        "user added to administrators group": 40,

        "ssh root login detected": 40,

        "successful rdp login": 20,

        "failed rdp logon": 10,

        "tcp network scan": 30,

        "suspicious network connection": 20,

        "process executed from temp or appdata": 20,

        "suspicious script or executable execution from temp/appdata": 20,

        "multiple network connection attempts": 15,

        "ssh username spraying": 20,

        "ssh single-account brute force": 20,

        "repeated administrator login failures": 20,

        "successful login after multiple failures": 40,

        "connexion réussie hors horaires": 30,

        "password change": 20,
    }


    for rule_fragment, base_score in rule_scores.items():

        if rule_fragment in rule:

            score += base_score

            reasons.append(
                f"Detection rule: {rule_fragment} (+{base_score})"
            )

            break


    # ========================================================
    # 2. SUSPICIOUS POWERSHELL
    # ========================================================

    if "powershell" in text:

        score += 10

        reasons.append(
            "PowerShell activity (+10)"
        )


    if (
        "-enc" in command
        or "-encodedcommand" in command
        or "encodedcommand" in text
    ):

        score += 40

        reasons.append(
            "Encoded PowerShell command (+40)"
        )


    if (
        "-windowstyle hidden" in command
        or "-w hidden" in command
        or "-hidden" in command
    ):

        score += 30

        reasons.append(
            "Hidden PowerShell execution (+30)"
        )


    # ========================================================
    # 3. DANGEROUS POWERSHELL COMMANDS
    # ========================================================

    if (
        "invoke-expression" in text
        or "invoke-expression" in command
        or "iex " in command
    ):

        score += 25

        reasons.append(
            "PowerShell dynamic execution / IEX (+25)"
        )


    if (
        "downloadstring" in command
        or "downloadfile" in command
        or "invoke-webrequest" in command
        or "iwr " in command
    ):

        score += 30

        reasons.append(
            "PowerShell network download (+30)"
        )


    if "frombase64string" in command:

        score += 30

        reasons.append(
            "PowerShell Base64 decoding (+30)"
        )


    # ========================================================
    # 4. SUSPICIOUS DOWNLOAD TOOLS
    # ========================================================

    download_tools = [
        "powershell",
        "curl",
        "wget",
        "certutil",
        "bitsadmin",
        "mshta"
    ]

    for tool in download_tools:

        if tool in command or tool in process:

            score += 20

            reasons.append(
                f"Suspicious download tool: {tool} (+20)"
            )

            break


    # ========================================================
    # 5. EXECUTABLE / SCRIPT DOWNLOAD
    # ========================================================

    executable_extensions = [
        ".exe",
        ".dll",
        ".ps1",
        ".bat",
        ".cmd",
        ".vbs",
        ".js",
        ".scr"
    ]

    for extension in executable_extensions:

        if extension in command:

            score += 30

            reasons.append(
                f"Executable/script activity: {extension} (+30)"
            )

            break


    # ========================================================
    # 6. TEMP / APPDATA EXECUTION
    # ========================================================

    suspicious_paths = [
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\temp\\",
        "/tmp/",
        "/var/tmp/"
    ]

    for path in suspicious_paths:

        if path in text:

            score += 30

            reasons.append(
                f"Execution from suspicious path: {path} (+30)"
            )

            break


    # ========================================================
    # 7. SUSPICIOUS PARENT -> CHILD
    # ========================================================

    suspicious_parent_child = [

        ("winword", "powershell"),
        ("excel", "powershell"),
        ("outlook", "powershell"),

        ("winword", "cmd"),
        ("excel", "cmd"),
        ("outlook", "cmd"),

        ("w3wp", "powershell"),
        ("apache", "bash")
    ]


    for parent_name, child_name in suspicious_parent_child:

        if (
            parent_name in parent
            and child_name in process
        ):

            score += 40

            reasons.append(
                f"Suspicious parent-child process: "
                f"{parent_name} -> {child_name} (+40)"
            )

            break


    # ========================================================
    # 8. REVERSE SHELL
    # ========================================================

    reverse_shell_patterns = [

        "/dev/tcp/",
        "bash -i",
        "nc -e",
        "ncat -e",
        "netcat",
        "tcpclient"
    ]


    for pattern in reverse_shell_patterns:

        if pattern in text:

            score += 50

            reasons.append(
                f"Reverse shell indicator: {pattern} (+50)"
            )

            break


    # ========================================================
    # 9. SUSPICIOUS NETWORK PORTS
    # ========================================================

    suspicious_ports = [
        "4444",
        "1337",
        "5555",
        "6666",
        "31337",
        "9001"
    ]


    if destination_port in suspicious_ports:

        score += 40

        reasons.append(
            f"Suspicious destination port: "
            f"{destination_port} (+40)"
        )


    # ========================================================
    # 10. NETWORK CONNECTION WITH SUSPICIOUS CONTENT
    # ========================================================

    if (
        "network connection" in rule
        and (
            "invoke-expression" in text
            or "powershell" in text
            or "downloadstring" in text
            or "downloadfile" in text
        )
    ):

        score += 25

        reasons.append(
            "Network connection associated with suspicious "
            "PowerShell activity (+25)"
        )


    # ========================================================
    # 11. WINDOWS EVENT LOG CLEARING
    # ========================================================

    log_clear_indicators = [

        "wevtutil cl",
        "clear-eventlog",
        "remove-eventlog",
        "event log cleared"
    ]


    if (
        "event log clearing" in rule
        or "log clearing" in rule
    ):

        for indicator in log_clear_indicators:

            if indicator in text:

                score += 60

                reasons.append(
                    f"Security log clearing: "
                    f"{indicator} (+60)"
                )

                break


    # ========================================================
    # 12. SECURITY SERVICE DISABLE
    # ========================================================

    if (
        "security service" in rule
        or "security service stop" in rule
    ):

        security_services = [
            "windefend",
            "windows defender",
            "security center",
            "disable",
            "stopped"
        ]

        for indicator in security_services:

            if indicator in text:

                score += 30

                reasons.append(
                    f"Security service indicator: "
                    f"{indicator} (+30)"
                )


    # ========================================================
    # 13. SSH AUTHORIZED KEY
    # ========================================================

    if (
        "ssh authorized key" in rule
        or "authorized key" in rule
    ):

        if (
            "authorized_keys" in text
            or "authorized key" in text
            or "ssh key" in text
        ):

            score += 50

            reasons.append(
                "SSH authorized key modification (+50)"
            )


    # ========================================================
    # 14. AUTHENTICATION EVENTS
    # ========================================================

    if event_code == "4625":

        score += 10

        reasons.append(
            "Windows failed logon event 4625 (+10)"
        )


    if event_code == "4624":

        if (
            "successful rdp login" in rule
            or "successful login" in rule
        ):

            score += 20

            reasons.append(
                "Successful authentication event (+20)"
            )


    # ========================================================
    # 15. SOURCE IP
    # ========================================================

    if source_ip:

        if (
            source_ip not in [
                "127.0.0.1",
                "::1",
                "0.0.0.0"
            ]
        ):

            if (
                "brute force" in rule
                or "spraying" in rule
                or "failed rdp" in rule
            ):

                score += 15

                reasons.append(
                    f"Remote source IP: {source_ip} (+15)"
                )


    # ========================================================
    # 16. CAP SCORE
    # ========================================================

    # Prevent a single event from becoming
    # unrealistically large.

    score = min(score, 100)


    return score, reasons


def is_true_positive(rule_name, row):

    """
    An event is kept (True Positive) when its
    suspiciousness score reaches TP_THRESHOLD.
    """

    score, _ = score_event(
        rule_name,
        row
    )

    return score >= TP_THRESHOLD

# ============================================================
# KIBANA RULE RETRIEVAL
# ============================================================

def fetch_kibana_rules():

    rules = []

    page = 1

    per_page = 50


    while True:

        response = requests.get(

            f"{KIBANA_URL}/api/alerting/rules/_find",

            auth=(

                KIBANA_USER,

                KIBANA_PASSWORD

            ),

            headers={

                "kbn-xsrf": "true",

                "Accept": "application/json"

            },

            params={

                "page": page,

                "per_page": per_page

            },

            verify=KIBANA_VERIFY_SSL,

            timeout=30

        )


        response.raise_for_status()


        data = response.json()


        batch = data.get(
            "data",
            []
        )


        rules.extend(batch)


        total = data.get(
            "total",
            0
        )


        print(

            f"Kibana page {page}: "
            f"{len(batch)} rule(s), "
            f"total={total}"

        )


        if (
            page * per_page >= total
            or not batch
        ):

            break


        page += 1


    esql_rules = []


    for rule in rules:

        rule_name = rule.get(

            "name",

            "Unnamed rule"

        )


        rule_type = rule.get(

            "rule_type_id",

            ""

        )


        # ----------------------------------------------------
        # Disabled rules
        # ----------------------------------------------------

        if not rule.get(
            "enabled",
            True
        ):

            print(

                f"[{rule_name}] "
                f"disabled"

            )

            continue


        # ----------------------------------------------------
        # Optional name filter
        # ----------------------------------------------------

        if (
            NAME_FILTER
            and NAME_FILTER.lower()
            not in rule_name.lower()
        ):

            continue


        # ----------------------------------------------------
        # ES|QL only
        # ----------------------------------------------------

        if rule_type != "siem.esqlRule":

            continue


        params = rule.get(

            "params",

            {}

        )


        esql_query = params.get(

            "query"

        )


        if not esql_query:

            print(

                f"[{rule_name}] "
                f"ES|QL rule but query is empty"

            )

            continue


        esql_rules.append({

            "id": rule.get("id"),

            "name": rule_name,

            "query": esql_query

        })


        print(

            f"[{rule_name}] "
            f"ES|QL rule found"

        )


    print(

        f"ES|QL rules found: "
        f"{len(esql_rules)}"

    )


    return esql_rules


# ============================================================
# EXECUTE ES|QL
# ============================================================

def run_esql(query):

    response = requests.post(

        ES_URL,

        auth=(

            ES_USER,

            ES_PASSWORD

        ),

        headers={

            "Content-Type":
            "application/json",

            "Accept":
            "application/json"

        },

        json={

            "query": query

        },

        verify=ES_VERIFY_SSL,

        timeout=30

    )


    response.raise_for_status()


    data = response.json()


    columns = [

        column["name"]

        for column in data.get(
            "columns",
            []
        )

    ]


    rows = data.get(

        "values",

        []

    )


    return [

        dict(
            zip(
                columns,
                row
            )
        )

        for row in rows

    ]


# ============================================================
# EMAIL
# ============================================================

def send_email(
    subject,
    body
):

    message = MIMEText(

        body,

        "plain",

        "utf-8"

    )


    message["Subject"] = subject

    message["From"] = EMAIL_FROM

    message["To"] = ", ".join(
        EMAIL_TO
    )


    with smtplib.SMTP(

        SMTP_HOST,

        SMTP_PORT

    ) as server:

        server.ehlo()

        server.starttls()

        server.ehlo()

        server.login(

            SMTP_USER,

            SMTP_PASSWORD

        )


        server.sendmail(

            EMAIL_FROM,

            EMAIL_TO,

            message.as_string()

        )


# ============================================================
# FORMAT ALERT EMAIL
# ============================================================


def build_email_body(
    rule_name,
    tp_rows,
    fp_count
):
    """
    Build a concise and readable SOC-style alert email.
    """

    lines = []

    lines.append("=" * 60)
    lines.append("              SECURITY ALERT")
    lines.append("=" * 60)
    lines.append("")

    lines.append(f"Detection Rule : {rule_name}")
    lines.append(f"True Positives : {len(tp_rows)}")
    lines.append(f"Filtered FPs   : {fp_count}")
    lines.append("")

    lines.append("-" * 60)
    lines.append("DETECTED EVENTS")
    lines.append("-" * 60)
    lines.append("")

    for index, row in enumerate(tp_rows, start=1):

        score, reasons = score_event(
            rule_name,
            row
        )

        timestamp = get_value(
            row,
            "@timestamp",
            "event.created",
            "event.ingested"
        )

        host = get_value(
            row,
            "host.name",
            "host.hostname"
        )

        user = get_value(
            row,
            "user.name",
            "winlog.event_data.TargetUserName"
        )

        source_ip = get_value(
            row,
            "source.ip",
            "winlog.event_data.IpAddress"
        )

        destination_ip = get_value(
            row,
            "destination.ip"
        )

        destination_port = get_value(
            row,
            "destination.port"
        )

        process = get_value(
            row,
            "process.name",
            "winlog.event_data.Image"
        )

        command = get_value(
            row,
            "process.command_line",
            "process.command",
            "winlog.event_data.CommandLine"
        )

        event_code = get_value(
            row,
            "event.code",
            "winlog.event_id"
        )

        message = get_value(
            row,
            "message"
        )

        lines.append(
            f"ALERT #{index}"
        )

        lines.append(
            f"Risk Score : {score}/100"
        )

        lines.append(
            f"Timestamp  : {timestamp or 'N/A'}"
        )

        lines.append(
            f"Host       : {host or 'N/A'}"
        )

        lines.append(
            f"User       : {user or 'N/A'}"
        )

        if event_code:
            lines.append(
                f"Event Code : {event_code}"
            )

        if source_ip:
            lines.append(
                f"Source IP  : {source_ip}"
            )

        if destination_ip:
            lines.append(
                f"Destination: {destination_ip}"
            )

        if destination_port:
            lines.append(
                f"Dest. Port : {destination_port}"
            )

        if process:
            lines.append(
                f"Process    : {process}"
            )

        if command:
            lines.append(
                f"Command    : {command}"
            )

        lines.append("")

        if reasons:

            lines.append(
                "Detection Reasons:"
            )

            for reason in reasons:

                lines.append(
                    f"  [+] {reason}"
                )

        if message and message not in command:

            lines.append("")

            lines.append(
                "Event Message:"
            )

            lines.append(
                f"  {message}"
            )

        lines.append("")

        lines.append("-" * 60)
        lines.append("")

    lines.append("=" * 60)
    lines.append("Generated automatically by the SOC alert monitor")
    lines.append("=" * 60)

    return "\n".join(lines)



# ============================================================
# MAIN
# ============================================================

def main():

    print()

    print(
        "=========================================="
    )

    print(
        " ES|QL Security Alert Monitor"
    )

    print(
        " TP/FP Filtering Enabled"
    )

    print(
        f" TP Threshold: {TP_THRESHOLD}"
    )

    print(
        "=========================================="
    )

    print()


    state = load_state()


    any_new_tp = False


    # ========================================================
    # FETCH RULES
    # ========================================================

    try:

        rules = fetch_kibana_rules()

    except Exception as e:

        print(

            f"ERROR fetching rules "
            f"from Kibana: {e}"

        )

        return


    print()

    print(

        f"Found {len(rules)} "
        f"ES|QL-based rule(s) "
        f"in Kibana."

    )

    print()


    # ========================================================
    # PROCESS RULES
    # ========================================================

    for rule in rules:

        rule_name = rule["name"]


        print()

        print(
            "------------------------------------------"
        )

        print(
            f"RULE: {rule_name}"
        )

        print(
            "------------------------------------------"
        )


        # ----------------------------------------------------
        # Previously seen events
        # ----------------------------------------------------

        seen = get_seen_hashes(

            state,

            rule_name

        )


        new_seen = set(seen)


        # ----------------------------------------------------
        # Execute query
        # ----------------------------------------------------

        try:

            rows = run_esql(

                rule["query"]

            )

        except Exception as e:

            print(

                f"[{rule_name}] "
                f"ERROR running ES|QL: {e}"

            )

            continue


        print(

            f"[{rule_name}] "
            f"Query returned "
            f"{len(rows)} row(s)"

        )


        # ----------------------------------------------------
        # Find new events
        # ----------------------------------------------------

        new_rows = []


        for row in rows:

            event_hash = row_hash(

                row

            )


            if event_hash not in seen:

                new_rows.append(

                    row

                )

                new_seen.add(

                    event_hash

                )


        if not new_rows:

            print(

                f"[{rule_name}] "
                f"No new matches"

            )


            set_seen_hashes(

                state,

                rule_name,

                new_seen

            )


            continue


        print(

            f"[{rule_name}] "
            f"{len(new_rows)} "
            f"new event(s)"

        )


        # ====================================================
        # TP / FP FILTER
        # ====================================================

        true_positive_rows = []

        false_positive_rows = []


        for row in new_rows:

            try:

                if is_true_positive(

                    rule_name,

                    row

                ):

                    true_positive_rows.append(

                        row

                    )

                else:

                    false_positive_rows.append(

                        row

                    )

            except Exception as e:

                # Fail-safe behavior:
                #
                # If classification fails,
                # DO NOT silently discard the alert.

                print(

                    f"[{rule_name}] "
                    f"TP/FP classification error: "
                    f"{e}"

                )

                print(

                    "Fail-safe: treating event as TP."

                )


                true_positive_rows.append(

                    row

                )


        # ====================================================
        # PRINT TP / FP SUMMARY
        # ====================================================

        print()

        print(

            f"[{rule_name}] "
            f"TP = {len(true_positive_rows)} | "
            f"FP = {len(false_positive_rows)}"

        )


        # ====================================================
        # EMAIL ONLY TP
        # ====================================================

        if true_positive_rows:

            any_new_tp = True


            body = build_email_body(

                rule_name,

                true_positive_rows,

                len(false_positive_rows)

            )


            subject = (

                "[Security Alert] "

                f"{rule_name} "

                f"({len(true_positive_rows)} TP)"

            )


            print()

            print(

                f"[{rule_name}] "
                f"Sending email for "
                f"{len(true_positive_rows)} TP event(s)"

            )


            try:

                send_email(

                    subject,

                    body

                )


                print(

                    f"[{rule_name}] "
                    f"Email sent successfully."

                )


            except Exception as e:

                print(

                    f"[{rule_name}] "
                    f"ERROR sending email: {e}"

                )


        else:

            print()

            print(

                f"[{rule_name}] "
                f"All new events classified "
                f"as FP."

            )

            print(

                f"[{rule_name}] "
                f"No email sent."

            )


        # ====================================================
        # SAVE STATE
        # ====================================================

        set_seen_hashes(

            state,

            rule_name,

            new_seen

        )


    # ========================================================
    # SAVE GLOBAL STATE
    # ========================================================

    save_state(state)


    print()

    print(
        "=========================================="
    )


    if any_new_tp:

        print(
            "TP alerts detected and processed."
        )

    else:

        print(
            "No new TP alerts."
        )


    print(
        "=========================================="
    )

    print()


# ============================================================
# START
# ============================================================

if __name__ == "__main__":

    main()

