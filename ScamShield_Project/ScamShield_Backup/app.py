
from flask import Flask, render_template, request, jsonify, send_file
from urllib.parse import urlparse
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape
import re
import sqlite3

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable
)

app = Flask(__name__)
DB_PATH = "/tmp/scamshield.db"

PATTERNS = [
    (r"\b(urgent|immediately|act now|last chance|within 24 hours)\b",
     18, "Urgency or pressure language"),
    (r"\b(verify|verification|suspend|blocked|deactivated|account locked)\b",
     16, "Account verification or suspension language"),
    (r"\b(otp|one[- ]time password|pin|cvv|password)\b",
     22, "Request or mention of sensitive credentials"),
    (r"\b(prize|winner|won|lottery|cashback|free gift|reward)\b",
     14, "Unexpected prize or reward language"),
    (r"\b(bank|upi|kyc|payment|refund)\b",
     10, "Financial or payment-related language"),
    (r"\b(click here|open link|tap here|login now)\b",
     14, "Prompt to click or open a link"),
    (r"(इनाम|लॉटरी|जीत गए|तुरंत|अभी क्लिक|खाता बंद|ओटीपी|पासवर्ड|केवाईसी|बैंक)",
     18, "Hindi scam-related or pressure language"),
    (r"\b(send money|transfer money|pay now|claim now)\b",
     18, "Request to send money or claim something"),
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"
}

SUSPICIOUS_TLDS = {
    ".zip", ".top", ".xyz", ".click", ".work", ".loan"
}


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

def analyze_url(raw):
    findings = []
    points = 0

    candidates = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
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
            findings.append(f"{host}: link does not use HTTPS")

        if host in SHORTENERS:
            points += 18
            findings.append(
                f"{host}: shortened link hides the final destination"
            )

        if "@" in parsed.netloc:
            points += 18
            findings.append(f"{host}: URL contains an @ symbol")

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


def analyze_text(text):
    reasons = []
    score = 0
    normalized = text.lower()

    for pattern, weight, description in PATTERNS:
        if re.search(pattern, normalized, flags=re.I):
            score += weight
            reasons.append(description)

    url_points, url_reasons = analyze_url(text)
    score += url_points
    reasons.extend(url_reasons)

    if re.search(r"!{2,}|\?{2,}", text):
        score += 5
        reasons.append(
            "Repeated punctuation may be used to create pressure"
        )

    if re.search(r"\b[A-Z]{5,}\b", text):
        score += 5
        reasons.append("Excessive capital letters")

    score = min(score, 100)

    if score >= 55:
        label = "High Risk"
        advice = (
            "Do not click links, share OTPs/passwords, or send money. "
            "Verify through the organisation's official app or website."
        )
    elif score >= 25:
        label = "Medium Risk"
        advice = (
            "Pause and verify the sender and any link independently "
            "before taking action."
        )
    else:
        label = "Low Risk"
        advice = (
            "No strong warning signals were detected, but this does "
            "not guarantee the message is safe."
        )

    if not reasons:
        reasons = ["No configured warning patterns were detected."]

    return {
        "score": score,
        "label": label,
        "reasons": reasons,
        "advice": advice
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.post("/api/analyze")
def analyze():
    payload = request.get_json(silent=True) or {}
    text = (payload.get("text") or "").strip()

    if not text:
        return jsonify({"error": "Paste a message or URL to analyze."}), 400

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


@app.post("/api/report")
def download_report():
    try:
        data = request.get_json(silent=True) or {}

        message = str(data.get("input_text", "")).strip()
        label = str(data.get("label", "Unknown"))
        advice = str(data.get("advice", "No advice available."))
        reasons = data.get("reasons", [])
        score = int(data.get("score", 0))

        if not message:
            return jsonify({
                "error": "No analyzed message was provided."
            }), 400

        if not 0 <= score <= 100:
            return jsonify({"error": "Invalid risk score."}), 400

        if not isinstance(reasons, list):
            return jsonify({"error": "Invalid analysis signals."}), 400

        # Create PDF in memory. No temporary file is required.
        pdf_buffer = BytesIO()

        document = SimpleDocTemplate(
            pdf_buffer,
            pagesize=A4,
            rightMargin=20 * mm,
            leftMargin=20 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
            title="ScamShield Security Report",
            author="ScamShield"
        )

        styles = getSampleStyleSheet()

        styles.add(ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=23,
            leading=29,
            textColor=colors.HexColor("#10243A"),
            alignment=TA_CENTER,
            spaceAfter=5
        ))

        styles.add(ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            fontSize=13,
            leading=18,
            textColor=colors.HexColor("#087F83"),
            spaceBefore=12,
            spaceAfter=7
        ))

        styles.add(ParagraphStyle(
            name="ReportBody",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            textColor=colors.HexColor("#263648"),
            wordWrap="CJK"
        ))

        styles.add(ParagraphStyle(
            name="SmallNote",
            parent=styles["BodyText"],
            fontSize=8,
            leading=12,
            textColor=colors.HexColor("#687789")
        ))

        story = []

        story.append(Paragraph("SCAMSHIELD", styles["ReportTitle"]))
        story.append(Paragraph(
            "MESSAGE SAFETY INTELLIGENCE",
            ParagraphStyle(
                name="Subtitle",
                parent=styles["Normal"],
                alignment=TA_CENTER,
                fontSize=9,
                textColor=colors.HexColor("#087F83")
            )
        ))

        story.append(Spacer(1, 8 * mm))
        story.append(HRFlowable(
            width="100%",
            thickness=1,
            color=colors.HexColor("#D7E2EA")
        ))
        story.append(Spacer(1, 5 * mm))

        story.append(Paragraph(
            "SECURITY ANALYSIS REPORT",
            styles["Heading1"]
        ))

        story.append(Paragraph(
            f"Generated: {datetime.now().strftime('%d %B %Y, %I:%M %p')}",
            styles["SmallNote"]
        ))

        story.append(Spacer(1, 5 * mm))

        risk_color = (
            "#DC3545" if score >= 55
            else "#D49A20" if score >= 25
            else "#159B87"
        )

        score_table = Table(
            [[
                Paragraph(
                    f'<font color="{risk_color}"><b>{score}/100</b></font>',
                    ParagraphStyle(
                        name="Score",
                        fontSize=23,
                        alignment=TA_CENTER,
                        leading=28
                    )
                ),
                Paragraph(
                    f"<b>{escape(label)}</b><br/>Risk classification",
                    styles["ReportBody"]
                )
            ]],
            colWidths=[45 * mm, 115 * mm]
        )

        score_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1),
             colors.HexColor("#EEF5F8")),
            ("BOX", (0, 0), (-1, -1), 0.8,
             colors.HexColor("#D7E2EA")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ("TOPPADDING", (0, 0), (-1, -1), 12),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 12)
        ]))

        story.append(score_table)

        story.append(Paragraph(
            "Original Message / URL",
            styles["SectionHeading"]
        ))

        story.append(Paragraph(
            escape(message).replace("\n", "<br/>"),
            styles["ReportBody"]
        ))

        story.append(Paragraph(
            "Signals Detected",
            styles["SectionHeading"]
        ))

        for reason in reasons:
            story.append(Paragraph(
                "&#8226; " + escape(str(reason)),
                styles["ReportBody"]
            ))
            story.append(Spacer(1, 2))

        story.append(Paragraph(
            "Recommended Action",
            styles["SectionHeading"]
        ))

        advice_table = Table(
            [[Paragraph(escape(advice), styles["ReportBody"])]],
            colWidths=[160 * mm]
        )

        advice_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1),
             colors.HexColor("#EAF6F4")),
            ("BOX", (0, 0), (-1, -1), 0.8,
             colors.HexColor("#B8DED7")),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 10),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 10)
        ]))

        story.append(advice_table)

        story.append(Spacer(1, 10 * mm))

        story.append(Paragraph(
            "Disclaimer",
            styles["SectionHeading"]
        ))

        story.append(Paragraph(
            "This report is generated using a heuristic screening system. "
            "It is an educational tool, not a guarantee or a definitive "
            "fraud verdict. A low risk score does not prove that a "
            "message or link is safe. Always verify independently.",
            styles["SmallNote"]
        ))

        story.append(Spacer(1, 8 * mm))

        story.append(HRFlowable(
            width="100%",
            thickness=0.7,
            color=colors.HexColor("#D7E2EA")
        ))

        story.append(Paragraph(
            "SCAMSHIELD | Stay alert. Verify independently.",
            ParagraphStyle(
                name="Footer",
                parent=styles["SmallNote"],
                alignment=TA_CENTER
            )
        ))

        document.build(story)

        pdf_buffer.seek(0)

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name="ScamShield_Security_Report.pdf"
        )

    except (ValueError, TypeError):
        return jsonify({
            "error": "Invalid report data. Please analyze the message again."
        }), 400

    except Exception:
        app.logger.exception("PDF report generation failed")
        return jsonify({
            "error": "PDF generation failed. Check the Flask terminal."
        }), 500


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
