
from flask import Flask, render_template, request, jsonify, send_file
from urllib.parse import urlparse
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

import re
import sqlite3

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


app = Flask(__name__)
DB_PATH = "/tmp/scamshield.db"


# -----------------------------------------
# SCAM DETECTION PATTERNS
# -----------------------------------------

PATTERNS = [
    (
        r"\b(urgent|immediately|act now|last chance|within 24 hours)\b",
        18,
        "Urgency or pressure language"
    ),
    (
        r"\b(verify|verification|suspend|blocked|deactivated|account locked)\b",
        16,
        "Account verification or suspension language"
    ),
    (
        r"\b(otp|one[- ]time password|pin|cvv|password)\b",
        22,
        "Request or mention of sensitive credentials"
    ),
    (
        r"\b(prize|winner|won|lottery|cashback|free gift|reward)\b",
        14,
        "Unexpected prize or reward language"
    ),
    (
        r"\b(bank|upi|kyc|payment|refund)\b",
        10,
        "Financial or payment-related language"
    ),
    (
        r"\b(click here|open link|tap here|login now)\b",
        14,
        "Prompt to click or open a link"
    ),
    (
        r"(इनाम|लॉटरी|जीत गए|तुरंत|अभी क्लिक|खाता बंद|ओटीपी|पासवर्ड|केवाईसी|बैंक)",
        18,
        "Hindi scam-related or pressure language"
    ),
    (
        r"\b(send money|transfer money|pay now|claim now)\b",
        18,
        "Request to send money or claim something"
    )
]


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy"
}


SUSPICIOUS_TLDS = {
    ".zip",
    ".top",
    ".xyz",
    ".click",
    ".work",
    ".loan"
}


# -----------------------------------------
# DATABASE INITIALIZATION
# -----------------------------------------

def init_db():

    with sqlite3.connect(DB_PATH) as con:

        con.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                input_text TEXT NOT NULL,
                score INTEGER NOT NULL,
                label TEXT NOT NULL,
                reasons TEXT NOT NULL
            )
        """)
# Initialize database when Flask imports the application
init_db()

# -----------------------------------------
# URL ANALYSIS
# -----------------------------------------

def analyze_url(raw):

    findings = []
    points = 0

    candidates = re.findall(
        r"""https?://[^\s<>"']+|www\.[^\s<>"']+""",
        raw,
        flags=re.I
    )

    for item in candidates:

        url = item.rstrip(".,;:!?)")

        parsed = urlparse(
            url if url.startswith(("http://", "https://"))
            else "http://" + url
        )

        host = (parsed.hostname or "").lower()

        if not host:
            continue

        if parsed.scheme == "http":

            points += 8

            findings.append(
                f"{host}: link does not use HTTPS"
            )

        if host in SHORTENERS:

            points += 18

            findings.append(
                f"{host}: shortened link hides the final destination"
            )

        if "@" in parsed.netloc:

            points += 18

            findings.append(
                f"{host}: URL contains an @ symbol"
            )

        if host.startswith("xn--") or ".xn--" in host:

            points += 15

            findings.append(
                f"{host}: internationalized domain; verify carefully"
            )

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):

            points += 12

            findings.append(
                f"{host}: domain uses a less common high-risk TLD"
            )

        if len(host) > 35 or host.count("-") >= 3:

            points += 8

            findings.append(
                f"{host}: unusually long or heavily hyphenated domain"
            )

    return min(points, 35), findings


# -----------------------------------------
# TEXT ANALYSIS ENGINE
# -----------------------------------------

def analyze_text(text):

    reasons = []
    score = 0

    normalized = text.lower()

    for pattern, weight, description in PATTERNS:

        if re.search(pattern, normalized, flags=re.I):

            score += weight

            reasons.append(description)

    # URL analysis

    url_points, url_reasons = analyze_url(text)

    score += url_points

    reasons.extend(url_reasons)

    # Repeated punctuation

    if re.search(r"!{2,}|\?{2,}", text):

        score += 5

        reasons.append(
            "Repeated punctuation may be used to create pressure"
        )

    # Excessive capital letters

    if re.search(r"\b[A-Z]{5,}\b", text):

        score += 5

        reasons.append(
            "Excessive capital letters"
        )

    # Final risk score

    score = min(score, 100)

    if score >= 55:

        label = "High Risk"

        advice = (
            "Do not click links, share OTPs/passwords, "
            "or send money. Verify through the organisation's "
            "official app or website."
        )

    elif score >= 25:

        label = "Medium Risk"

        advice = (
            "Pause and verify the sender and any link "
            "independently before taking action."
        )

    else:

        label = "Low Risk"

        advice = (
            "No strong warning signals were detected, "
            "but this does not guarantee the message is safe."
        )

    if not reasons:

        reasons = [
            "No configured warning patterns were detected."
        ]

    return {
        "score": score,
        "label": label,
        "reasons": reasons,
        "advice": advice
    }


# -----------------------------------------
# HOME PAGE
# -----------------------------------------

@app.route("/")
def home():

    return render_template("index.html")


# -----------------------------------------
# MESSAGE ANALYSIS API
# -----------------------------------------

@app.post("/api/analyze")
def analyze():

    payload = request.get_json(silent=True) or {}

    text = (payload.get("text") or "").strip()

    if not text:

        return jsonify({
            "error": "Paste a message or URL to analyze."
        }), 400

    if len(text) > 5000:

        return jsonify({
            "error": "Please keep the input under 5,000 characters."
        }), 400

    result = analyze_text(text)

    with sqlite3.connect(DB_PATH) as con:

        con.execute(
            """
            INSERT INTO analyses
            (created_at, input_text, score, label, reasons)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                datetime.now().isoformat(timespec="seconds"),
                text[:1000],
                result["score"],
                result["label"],
                "; ".join(result["reasons"])
            )
        )

    return jsonify(result)


# -----------------------------------------
# ANALYSIS HISTORY API
# -----------------------------------------

@app.get("/api/history")
def history():

    with sqlite3.connect(DB_PATH) as con:

        con.row_factory = sqlite3.Row

        rows = con.execute(
            """
            SELECT id, created_at, input_text, score, label
            FROM analyses
            ORDER BY id DESC
            LIMIT 8
            """
        ).fetchall()

    return jsonify([dict(row) for row in rows])


# -----------------------------------------
# PDF SECURITY REPORT GENERATOR
# -----------------------------------------

@app.post("/api/report")
def generate_report():

    payload = request.get_json(silent=True) or {}

    message = (payload.get("text") or "").strip()

    if not message:

        return jsonify({
            "error": "No message available for report."
        }), 400

    if len(message) > 5000:

        return jsonify({
            "error": "Message is too long."
        }), 400

    # Recalculate the result on the server.
    # Never trust a risk score supplied by the browser.

    result = analyze_text(message)

    score = result["score"]
    label = result["label"]
    advice = result["advice"]
    reasons = result["reasons"]

    # Create PDF in memory

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm
    )

    # PDF styles

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            textColor=colors.HexColor("#12304A"),
            fontSize=23,
            spaceAfter=12
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            textColor=colors.HexColor("#087F83"),
            spaceBefore=14,
            spaceAfter=8
        )
    )

    # Report content

    story = [

        Paragraph(
            "SCAMSHIELD",
            styles["ReportTitle"]
        ),

        Paragraph(
            "MESSAGE SAFETY ANALYSIS REPORT",
            styles["Heading2"]
        ),

        Spacer(1, 8),

        Paragraph(
            "Generated: " +
            datetime.now().strftime("%d %B %Y, %I:%M %p"),
            styles["Normal"]
        ),

        Spacer(1, 18),

        Paragraph(
            "Risk Assessment",
            styles["SectionHeading"]
        )
    ]

    # Risk color

    risk_color = (
        colors.HexColor("#D94848")
        if score >= 55
        else colors.HexColor("#C58B20")
        if score >= 25
        else colors.HexColor("#16856B")
    )

    # Risk summary table

    summary = Table(
        [
            ["RISK SCORE", "CLASSIFICATION"],
            [f"{score}/100", label]
        ],
        colWidths=[75 * mm, 75 * mm]
    )

    summary.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#EAF1F5")
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.HexColor("#29445A")
            ),
            (
                "TEXTCOLOR",
                (0, 1),
                (-1, 1),
                risk_color
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                13
            ),
            (
                "FONTNAME",
                (0, 1),
                (-1, 1),
                "Helvetica-Bold"
            ),
            (
                "ALIGN",
                (0, 0),
                (-1, -1),
                "CENTER"
            ),
            (
                "BOX",
                (0, 0),
                (-1, -1),
                0.8,
                colors.lightgrey
            ),
            (
                "INNERGRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.lightgrey
            ),
            (
                "TOPPADDING",
                (0, 0),
                (-1, -1),
                12
            ),
            (
                "BOTTOMPADDING",
                (0, 0),
                (-1, -1),
                12
            )
        ])
    )

    story.extend([
        summary,
        Spacer(1, 18)
    ])

    # Scanned message

    story.append(
        Paragraph(
            "Scanned Message",
            styles["SectionHeading"]
        )
    )

    safe_message = escape(message).replace("\n", "<br/>")

    story.append(
        Paragraph(
            safe_message,
            styles["BodyText"]
        )
    )

    # Warning signals

    story.append(
        Paragraph(
            "Detected Warning Signals",
            styles["SectionHeading"]
        )
    )

    for reason in reasons:

        story.append(
            Paragraph(
                "&#8226; " + escape(str(reason)),
                styles["BodyText"]
            )
        )

        story.append(Spacer(1, 5))

    # Recommended action

    story.append(
        Paragraph(
            "Recommended Action",
            styles["SectionHeading"]
        )
    )

    story.append(
        Paragraph(
            escape(advice),
            styles["BodyText"]
        )
    )

    # Disclaimer

    story.append(Spacer(1, 22))

    story.append(
        Paragraph(
            "Disclaimer: This report is generated by a heuristic "
            "screening prototype. It is not definitive proof of "
            "fraud or safety. Always verify messages through "
            "official channels.",
            styles["Italic"]
        )
    )

    # Build PDF

    doc.build(story)

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="ScamShield_Security_Report.pdf"
    )


# -----------------------------------------
# RUN APPLICATION
# -----------------------------------------

if __name__ == "__main__":

    init_db()

    app.run(debug=True)
