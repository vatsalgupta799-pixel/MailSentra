"""Deterministic parser for the student survey PDF OCR text.

Parses every timestamped response row from the Google Form PDF export
into structured CSV and JSON files and validates all categorical fields.
"""

import csv
import json
import re
from pathlib import Path

RAW_OCR = r"""01/12/2026 19:01:17 3rd Year Once a day Outlook Yes, and I understand them Yes No Urgent or threatening language, Suspicious links, Spelling or grammar mistakes, Requests for passwords or personal information Ignore it No Somewhat confident Yes Very useful Suspicious link detection Yes
01/12/2026 19:02:48 3rd Year Once a day Outlook Yes, and I understand them Yes Yes Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Ignore it Yes Not very confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Malicious attachment detection Yes
01/12/2026 19:05:06 3rd Year A few times a week Outlook Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Requests for passwords or personal information Ignore it No Somewhat confident Yes Very useful Phishing email detection Yes
01/12/2026 19:07:11 3rd Year A few times a week Gmail Yes, but I know very little Somewhat Not sure Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it Not sure Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 19:09:07 3rd Year A few times a week Outlook Yes, but I know very little Somewhat No Urgent or threatening language, Spelling or grammar mistakes, Requests for passwords or personal information Delete it immediately No Somewhat confident Maybe Not useful Phishing email detection Maybe Na
01/12/2026 19:13:32 3rd Year A few times a week Gmail Yes, but I know very little No Not sure I am not sure Delete it immediately Not sure Somewhat confident Maybe Somewhat useful Warning messages for risky emails Maybe
01/12/2026 19:13:42 3rd Year A few times a week Gmail Yes, but I know very little Yes No Unknown sender, Suspicious links, Unexpected attachments Ignore it Yes Somewhat confident Yes Somewhat useful Phishing email detection, Malicious attachment detection, Risk level (Low, Medium, High) Maybe Reporting for phishing emails that immediately blocks the sender across the entire organization
01/12/2026 19:19:23 3rd Year Several times a day Outlook Yes, and I understand them Somewhat No Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information, I am not sure Report it Yes Not confident at all Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 19:20:00 3rd Year Rarely Outlook Yes, and I understand them Somewhat Yes Unknown sender, Urgent or threatening language, Suspicious links, Requests for passwords or personal information Ignore it Not sure Not very confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails Yes
01/12/2026 19:21:04 3rd Year Rarely Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Somewhat confident Maybe Very useful Phishing email detection, Suspicious link detection, Malicious attachment detection Yes
01/12/2026 19:24:35 3rd Year Several times a day Gmail Yes, but I know very little Yes Yes Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Ignore it Not sure Somewhat confident Maybe Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 19:31:09 2nd Year A few times a week Gmail No No Not sure Unknown sender, Urgent or threatening language, Requests for passwords or personal information, I am not sure Ignore it No Not very confident No Not useful Phishing email detection, Sender identity verification, Risk level (Low, Medium, High) Maybe
01/12/2026 19:34:10 3rd Year Several times a day Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Very confident Maybe Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 19:36:51 3rd Year A few times a week Outlook Yes, and I understand them Yes Not sure Unknown sender, Urgent or threatening language, Suspicious links, Requests for passwords or personal information Report it No Somewhat confident No Very useful Phishing email detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails Yes
01/12/2026 19:38:30 3rd Year Rarely Gmail Yes, and I understand them Somewhat Not sure Suspicious links, Requests for passwords or personal information Ignore it No Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Maybe easy to understand ui for parents or senior citizens as they are most prone to these attacks
01/12/2026 19:39:39 4th Year Rarely Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Report it No Somewhat confident Maybe Somewhat useful Phishing email detection, Malicious attachment detection, Risk level (Low, Medium, High) Maybe
01/12/2026 19:42:09 3rd Year A few times a week Outlook Yes, and I understand them Yes Yes Unknown sender, Requests for passwords or personal information Ignore it Not sure Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Malicious attachment detection, Warning messages for risky emails Yes
01/12/2026 19:42:16 4th Year Several times a day Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it Yes Very confident Maybe Somewhat useful Phishing email detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Maybe
01/12/2026 19:42:23 1st Year Several times a day Gmail Yes, but I know very little No Not sure Suspicious links Delete it immediately Not sure Not very confident Maybe Very useful Warning messages for risky emails Yes
01/12/2026 19:45:52 3rd Year Rarely University email Yes, and I understand them Yes Yes Suspicious links, Requests for passwords or personal information Ignore it Not sure Very confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes No
01/12/2026 19:46:02 3rd Year Several times a day Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments Report it No Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Warning messages for risky emails, Risk level (Low, Medium, High) Maybe
01/12/2026 19:47:52 2nd Year Once a day Gmail Yes, but I know very little Somewhat Yes Urgent or threatening language Report it Yes Not very confident Maybe Somewhat useful Suspicious link detection Maybe No comments
01/12/2026 19:49:30 3rd Year A few times a week Gmail Yes, and I understand them Somewhat No Urgent or threatening language, Unexpected attachments, Spelling or grammar mistakes Delete it immediately Yes Very confident No Not useful Suspicious link detection, Sender identity verification, Warning messages for risky emails Maybe
01/12/2026 19:49:41 3rd Year Several times a day Gmail Yes, and I understand them Yes No Urgent or threatening language Ignore it No Somewhat confident No Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection Yes
01/12/2026 19:54:02 3rd Year Several times a day Outlook Yes, and I understand them Yes Not sure Suspicious links, Requests for passwords or personal information Ignore it No Somewhat confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Malicious attachment detection, Risk level (Low, Medium, High) Yes
01/12/2026 19:59:45 1st Year Several times a day Gmail Yes, and I understand them Yes No Unknown sender Delete it immediately Yes Very confident Maybe Not sure Risk level (Low, Medium, High) Yes Ss
01/12/2026 20:02:41 4th Year A few times a week Gmail Yes, but I know very little Yes Yes Unknown sender, Suspicious links, Unexpected attachments Ignore it Yes Somewhat confident Yes Very useful Suspicious link detection, Sender identity verification Yes
01/12/2026 20:11:59 3rd Year A few times a week Gmail Yes, and I understand them Yes Not sure Unknown sender, Urgent or threatening language, Suspicious links, Requests for passwords or personal information Report it No Very confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Maybe
01/12/2026 20:26:20 3rd Year Rarely Gmail Yes, and I understand them Yes No Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Report it No Somewhat confident Maybe Somewhat useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 20:40:03 4th Year Several times a day Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments Report it Not sure Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Malicious attachment detection, Warning messages for risky emails Yes
01/12/2026 20:41:09 3rd Year A few times a week Gmail Yes, and I understand them Yes Yes Unknown sender, Suspicious links Report it No Somewhat confident No Not sure Sender identity verification Maybe
01/12/2026 20:43:24 3rd Year Several times a day Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Very confident Maybe Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails Maybe
01/12/2026 20:43:49 3rd Year Several times a day Outlook Yes, and I understand them Yes Yes Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Report it Yes Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection Yes
01/12/2026 20:44:06 3rd Year Several times a day Gmail Yes, and I understand them Yes No Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Ignore it No Somewhat confident Maybe Very useful Warning messages for risky emails Yes
01/12/2026 20:44:11 3rd Year A few times a week Outlook Yes, and I understand them Yes Yes Unknown sender, Suspicious links, Unexpected attachments Ignore it No Somewhat confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Maybe
01/12/2026 20:44:37 3rd Year Several times a day Gmail Yes, and I understand them Yes Yes Urgent or threatening language, Suspicious links, Spelling or grammar mistakes, Requests for passwords or personal information Report it No Very confident Yes Very useful Suspicious link detection, Malicious attachment detection Yes
01/12/2026 20:45:37 3rd Year Several times a day University email Yes, and I understand them Yes No Urgent or threatening language, Suspicious links, Spelling or grammar mistakes, Requests for passwords or personal information Report it No Somewhat confident Yes Somewhat useful Phishing email detection Yes
01/12/2026 20:47:24 3rd Year Several times a day Outlook Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Report it No Very confident Maybe Very useful Phishing email detection, Suspicious link detection, Malicious attachment detection, Warning messages for risky emails Maybe I would suggest adding real-time phishing detection, automatic spam filtering, suspicious link scanning, attachment malware detection, multi-factor authentication, and instant alerts for suspicious login attempts
01/12/2026 20:47:44 3rd Year Several times a day University email Yes, and I understand them Yes No Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Delete it immediately No Somewhat confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails Maybe …
01/12/2026 20:49:21 3rd Year Several times a day Outlook Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links Ignore it No Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Risk level (Low, Medium, High) Yes
01/12/2026 20:53:39 4th Year Once a day University email Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Requests for passwords or personal information, I am not sure Report it Not sure Not confident at all Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 20:57:38 3rd Year Once a day Gmail Yes, and I understand them Yes Not sure Unknown sender, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Somewhat confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Sender identity verification Yes
01/12/2026 21:01:07 3rd Year A few times a week Outlook Yes, and I understand them Somewhat No Urgent or threatening language Report it Not sure Not very confident Maybe Somewhat useful Warning messages for risky emails Maybe
01/12/2026 21:06:32 3rd Year A few times a week University email Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Ignore it No Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes An option to report it where it could be checked in sandbox env by cyber security professionals
01/12/2026 21:08:07 3rd Year Several times a day Gmail Yes, but I know very little Somewhat Not sure Unknown sender, Suspicious links, Requests for passwords or personal information Report it No Somewhat confident Maybe Very useful Phishing email detection Yes
01/12/2026 21:09:51 3rd Year Several times a day Outlook Yes, and I understand them Yes No Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it Yes Very confident Maybe Somewhat useful Sender identity verification Maybe Take caution
01/12/2026 21:16:22 2nd Year A few times a week Gmail Yes, but I know very little Somewhat Yes Suspicious links, Unexpected attachments, Spelling or grammar mistakes Report it Yes Somewhat confident Yes Somewhat useful Phishing email detection, Sender identity verification, Malicious attachment detection Maybe
01/12/2026 21:22:30 3rd Year Several times a day Outlook Yes, and I understand them Yes Yes Unknown sender, Suspicious links, Spelling or grammar mistakes, Requests for passwords or personal information Delete it immediately No Very confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 21:23:09 3rd Year Once a day Outlook Yes, and I understand them Yes Yes Unknown sender, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 21:30:36 2nd Year Rarely Gmail Yes, but I know very little Somewhat Not sure Unknown sender, Suspicious links, I am not sure Report it No Somewhat confident Maybe Somewhat useful Phishing email detection, Suspicious link detection Maybe
01/12/2026 21:38:31 3rd Year Rarely Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links Report it Yes Somewhat confident Yes Somewhat useful Suspicious link detection, Sender identity verification, Warning messages for risky emails Yes Xxd
01/12/2026 21:48:43 4th Year Once a day Outlook Yes, and I understand them Yes Yes Unknown sender, Suspicious links Ignore it Yes Very confident Yes Very useful Phishing email detection Yes
01/12/2026 21:54:29 3rd Year Rarely Outlook No No Not sure Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it Not sure Not very confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes
01/12/2026 21:55:18 3rd Year Several times a day Gmail Yes, and I understand them Yes No Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Report it No Very confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Sender identity verification Yes
01/12/2026 21:57:23 3rd Year A few times a week Outlook No No Not sure Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Not very confident Yes Not sure Warning messages for risky emails Maybe
01/12/2026 21:58:30 3rd Year Several times a day Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Report it Not sure Somewhat confident Yes Somewhat useful Sender identity verification, Malicious attachment detection, Risk level (Low, Medium, High) Yes
01/12/2026 21:59:08 1st Year A few times a week Gmail Yes, and I understand them Yes Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information Ignore it Yes Very confident Yes Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Yes I think it's perfect
01/12/2026 22:01:12 3rd Year Once a day Gmail No No Not sure Urgent or threatening language, Suspicious links Report it No Not confident at all Maybe Somewhat useful Sender identity verification, Malicious attachment detection Maybe Nothings
01/12/2026 22:01:12 2nd Year A few times a week Gmail Yes, but I know very little Somewhat Yes Requests for passwords or personal information Report it No Not very confident Yes Very useful Phishing email detection Yes
01/12/2026 22:01:55 3rd Year Several times a day Gmail Yes, and I understand them Somewhat No Unknown sender, Urgent or threatening language, Suspicious links, Requests for passwords or personal information Delete it immediately No Very confident Yes Somewhat useful Phishing email detection, Suspicious link detection, Warning messages for risky emails Yes Everything
01/12/2026 22:08:59 3rd Year Several times a day Gmail Yes, and I understand them Somewhat No Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Somewhat confident Maybe Somewhat useful Malicious attachment detection, Warning messages for risky emails Maybe Behavioral AI models that learn each user's normal communication patterns and flag anomalies (unusual sender, tone, request timing
01/12/2026 22:09:46 3rd Year Once a day Gmail Yes, but I know very little Somewhat Not sure Urgent or threatening language Open its links to check No Somewhat confident Maybe Somewhat useful Sender identity verification Maybe Nothing
01/12/2026 22:13:29 2nd Year A few times a week Gmail Yes, but I know very little Somewhat No Suspicious links Report it No Not very confident No Somewhat useful Suspicious link detection Maybe Yoo
01/12/2026 22:15:05 2nd Year Several times a day Gmail Yes, but I know very little Somewhat No Suspicious links Report it Yes Somewhat confident No Somewhat useful Phishing email detection Yes Hehe
01/12/2026 22:15:39 2nd Year Once a day Gmail Yes, but I know very little Somewhat Yes Unknown sender, Urgent or threatening language, Suspicious links Report it No Somewhat confident No Somewhat useful Phishing email detection, Suspicious link detection, Malicious attachment detection Maybe Be more knowledgeable
01/12/2026 22:16:23 3rd Year Rarely Gmail No No Not sure I am not sure Ignore it No Not confident at all Yes Not useful Suspicious link detection Maybe Easier accessibility
01/12/2026 22:17:55 1st Year Rarely Gmail Yes, and I understand them Somewhat No Suspicious links Ignore it No Not very confident No Very useful Malicious attachment detection Maybe Ok
01/12/2026 22:18:44 1st Year Once a day Yahoo Mail Yes, and I understand them Somewhat No Urgent or threatening language Delete it immediately Yes Very confident Yes Very useful Phishing email detection Yes Ok
01/12/2026 22:20:43 2nd Year A few times a week Gmail Yes, and I understand them Yes No Unknown sender, Suspicious links, Unexpected attachments, Spelling or grammar mistakes Ignore it No Very confident Yes Somewhat useful Suspicious link detection, Sender identity verification, Malicious attachment detection Yes Probably something like a anonymous cloud browser to open or test the links somewhere else than local device to flag suspicious links from genuine ones
01/12/2026 22:23:20 3rd Year Rarely Gmail No No Not sure Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Spelling or grammar mistakes, Requests for passwords or personal information, I am not sure Ignore it Not sure Very confident Maybe Not sure Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails, Risk level (Low, Medium, High) Maybe ewtrgyu[
01/12/2026 22:24:19 3rd Year Rarely Outlook No No Not sure Suspicious links Ask someone for help Yes Very confident Yes Very useful Suspicious link detection, Sender identity verification Maybe No
01/12/2026 22:24:41 3rd Year Several times a day Other No No Not sure I am not sure Ask someone for help Not sure Not confident at all Maybe Not sure Risk level (Low, Medium, High) No Matherchod
01/12/2026 22:25:44 3rd Year Rarely Other Yes, but I know very little No No Unknown sender, Urgent or threatening language, Unexpected attachments Report it Yes Very confident Maybe Not sure Malicious attachment detection, Warning messages for risky emails Yes
01/12/2026 22:43:49 4th Year Rarely University email No No Not sure I am not sure Ask someone for help Not sure Not confident at all Maybe Not sure Sender identity verification Yes Aditya Jain
01/12/2026 22:47:17 2nd Year A few times a week Gmail No No Yes Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information, I am not sure Ignore it Yes Not confident at all Maybe Somewhat useful Suspicious link detection, Sender identity verification, Warning messages for risky emails Maybe
01/12/2026 22:49:59 3rd Year Several times a day Outlook Yes, and I understand them Yes Yes Unknown sender, Suspicious links Ignore it Yes Somewhat confident Yes Somewhat useful Sender identity verification Maybe
01/12/2026 22:51:40 3rd Year Several times a day Gmail Yes, and I understand them Yes Yes Suspicious links, Spelling or grammar mistakes Ignore it No Very confident Maybe Not useful Warning messages for risky emails Maybe
01/12/2026 22:52:27 2nd Year Once a day Gmail No No Not sure Suspicious links Report it No Very confident Yes Very useful Phishing email detection, Risk level (Low, Medium, High) Maybe
01/12/2026 23:12:56 1st Year A few times a week Gmail No No Not sure Unknown sender Ignore it Not sure Not confident at all Yes Somewhat useful Suspicious link detection Maybe Idk
01/12/2026 23:18:54 1st Year Several times a day Gmail Yes, but I know very little No No Unknown sender, Urgent or threatening language, Suspicious links, Unexpected attachments, Requests for passwords or personal information Report it No Not very confident Maybe Very useful Phishing email detection, Suspicious link detection, Sender identity verification, Malicious attachment detection, Warning messages for risky emails Yes Enough
02/12/2026 05:20:25 3rd Year Once a day University email Yes, and I understand them Yes Not sure Unknown sender, Suspicious links, Requests for passwords or personal information Report it Not sure Somewhat confident Yes Very useful Phishing email detection, Suspicious link detection Maybe
02/12/2026 08:14:03 3rd Year A few times a week Outlook No No No I am not sure Open its links to check No Somewhat confident Yes Somewhat useful Malicious attachment detection Yes
02/12/2026 08:18:44 3rd Year Several times a day Outlook Yes, and I understand them Yes Yes Unknown sender, Suspicious links, Spelling or grammar mistakes Delete it immediately Yes Somewhat confident Maybe Somewhat useful Suspicious link detection, Warning messages for risky emails Maybe"""

Q1_OPTS = ["1st Year", "2nd Year", "3rd Year", "4th Year"]
Q2_OPTS = ["Several times a day", "Once a day", "A few times a week", "Rarely"]
Q3_OPTS = ["Gmail", "Outlook", "University email", "Yahoo Mail", "Other"]
Q4_OPTS = ["Yes, and I understand them", "Yes, but I know very little", "No"]
Q5_OPTS = ["Yes", "Somewhat", "No"]
Q6_OPTS = ["Not sure", "Yes", "No"]
Q8_OPTS = ["Report it", "Ignore it", "Delete it immediately", "Open its links to check", "Ask someone for help"]
Q9_OPTS = ["Not sure", "Yes", "No"]
Q10_OPTS = ["Very confident", "Somewhat confident", "Not very confident", "Not confident at all"]
Q11_OPTS = ["Yes", "Maybe", "No"]
Q12_OPTS = ["Very useful", "Somewhat useful", "Not sure", "Not useful"]
Q14_OPTS = ["Yes", "Maybe", "No"]

Q7_ALLOWED = [
    "Unknown sender",
    "Urgent or threatening language",
    "Suspicious links",
    "Unexpected attachments",
    "Spelling or grammar mistakes",
    "Requests for passwords or personal information",
    "I am not sure",
]

Q13_ALLOWED = [
    "Phishing email detection",
    "Suspicious link detection",
    "Sender identity verification",
    "Malicious attachment detection",
    "Warning messages for risky emails",
    "Risk level (Low, Medium, High)",
]


def consume_prefix(text: str, options: list[str], field_name: str, row_idx: int) -> tuple[str, str]:
    text = text.lstrip()
    for opt in sorted(options, key=len, reverse=True):
        if text.startswith(opt):
            rest = text[len(opt):]
            if not rest or rest[0] == " ":
                return opt, rest.lstrip()
    raise ValueError(f"Row {row_idx}: Could not match {field_name} in: {text[:80]!r}")


def consume_multiselect(text: str, allowed: list[str], next_options: list[str], field_name: str, row_idx: int) -> tuple[list[str], str]:
    # Find the earliest valid boundary where the remaining text starts with one of next_options
    # Wait: since multi-select items are comma-separated, we can greedily match allowed items!
    text = text.lstrip()
    selected = []
    while True:
        matched = None
        for opt in sorted(allowed, key=len, reverse=True):
            if text.startswith(opt):
                matched = opt
                break
        if not matched:
            raise ValueError(f"Row {row_idx}: Could not match {field_name} item in: {text[:80]!r}")
        selected.append(matched)
        text = text[len(matched):]
        if text.startswith(", "):
            text = text[2:]
        else:
            break
    return selected, text.lstrip()


def parse_all() -> list[dict]:
    lines = [ln.strip() for ln in RAW_OCR.strip().splitlines() if ln.strip()]
    records = []
    for idx, line in enumerate(lines, start=1):
        m = re.match(r"^(\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2})\s+(.*)$", line)
        if not m:
            raise ValueError(f"Row {idx}: Missing timestamp")
        ts, rest = m.group(1), m.group(2)

        q1, rest = consume_prefix(rest, Q1_OPTS, "Q1", idx)
        q2, rest = consume_prefix(rest, Q2_OPTS, "Q2", idx)
        q3, rest = consume_prefix(rest, Q3_OPTS, "Q3", idx)
        q4, rest = consume_prefix(rest, Q4_OPTS, "Q4", idx)
        q5, rest = consume_prefix(rest, Q5_OPTS, "Q5", idx)
        q6, rest = consume_prefix(rest, Q6_OPTS, "Q6", idx)
        q7, rest = consume_multiselect(rest, Q7_ALLOWED, Q8_OPTS, "Q7", idx)
        q8, rest = consume_prefix(rest, Q8_OPTS, "Q8", idx)
        q9, rest = consume_prefix(rest, Q9_OPTS, "Q9", idx)
        q10, rest = consume_prefix(rest, Q10_OPTS, "Q10", idx)
        q11, rest = consume_prefix(rest, Q11_OPTS, "Q11", idx)
        q12, rest = consume_prefix(rest, Q12_OPTS, "Q12", idx)
        q13, rest = consume_multiselect(rest, Q13_ALLOWED, Q14_OPTS, "Q13", idx)
        q14, rest = consume_prefix(rest, Q14_OPTS, "Q14", idx)
        q15 = rest.strip()

        records.append({
            "response_id": idx,
            "timestamp": ts,
            "year_of_study": q1,
            "email_check_frequency": q2,
            "primary_email_service": q3,
            "heard_about_phishing": q4,
            "knows_phishing_email": q5,
            "received_suspicious_email": q6,
            "suspicious_indicators": q7,
            "action_on_suspicious_email": q8,
            "clicked_suspicious_link": q9,
            "confidence_level": q10,
            "students_vulnerable": q11,
            "automated_system_useful": q12,
            "desired_features": q13,
            "trust_explainable_system": q14,
            "additional_suggestions": q15,
        })
    return records


def main():
    records = parse_all()
    out_dir = Path("data/survey")
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "student_survey_responses.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2, ensure_ascii=False)

    csv_path = out_dir / "student_survey_responses.csv"
    fieldnames = list(records[0].keys())
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            row = dict(r)
            row["suspicious_indicators"] = "; ".join(r["suspicious_indicators"])
            row["desired_features"] = "; ".join(r["desired_features"])
            writer.writerow(row)

    print(f"Successfully parsed and validated {len(records)} student survey responses!")
    print(f"Wrote {json_path} and {csv_path}")


if __name__ == "__main__":
    main()
