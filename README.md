# 🛡️ ScamShield – Smart Scam Message Detection System

**ScamShield** is a web-based scam detection application designed to identify potentially fraudulent messages and suspicious URLs. It analyzes message content using rule-based pattern matching and assigns a risk score to help users recognize possible online scams.

The application provides a simple interface where users can submit messages or links, view risk assessments, understand detected warning signals, and download security analysis reports in PDF format.

---

## 🚀 Features

- **Scam Message Detection:** Analyzes text messages to identify suspicious language and common scam patterns.
- **Suspicious URL Detection:** Checks URLs for potentially risky characteristics, including shortened links, unusual domain extensions, and insecure HTTP links.
- **Risk Score Calculation:** Assigns a score between 0 and 100 based on detected warning signals.
- **Risk Classification:** Categorizes analyzed messages into:
  - 🟢 Low Risk
  - 🟡 Medium Risk
  - 🔴 High Risk
- **Warning Signal Identification:** Displays the reasons behind the assigned risk score.
- **Analysis History:** Stores previous scans in an SQLite database and displays recent analysis records.
- **PDF Security Reports:** Generates downloadable PDF reports containing analysis results and recommended actions.
- **User-Friendly Interface:** Provides an interactive interface built using HTML, CSS, and JavaScript.

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Backend web framework |
| HTML5 | Website structure |
| CSS3 | Styling and responsive interface |
| JavaScript | Frontend functionality |
| SQLite | Database for analysis history |
| ReportLab | PDF report generation |
| Regular Expressions | Pattern-based scam detection |

---

## ⚙️ How ScamShield Works

1. The user enters a suspicious message or URL.
2. The frontend sends the input to the Flask backend.
3. The backend analyzes the content using predefined suspicious patterns and URL indicators.
4. Warning signals are identified and assigned weighted scores.
5. The total score is calculated and converted into a risk category.
6. The results and recommended actions are displayed to the user.
7. The analysis is stored in the SQLite database.
8. The user can download a PDF security analysis report.

---

## 📊 Risk Classification

| Risk Score | Risk Level |
|---|---|
| 0–24 | Low Risk |
| 25–54 | Medium Risk |
| 55–100 | High Risk |

**Note:** A low-risk result does not guarantee that a message is safe.

---

## 📁 Project Structure

```text
ScamShield/
│
├── app.py
│
├── templates/
│   └── index.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   │
│   ├── js/
│   │   └── script.js
│
├── requirements.txt
├── .gitignore
└── README.md
```

*The structure above is a representative layout. Adjust filenames and folders to match your actual project.*

---

## 💻 Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/shagunsingh020202-max/scam_shield.git
```

### 2. Navigate to the Project Directory

```bash
cd scam_shield
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
python -m flask --app app run --debug
```

### 7. Open in Your Browser

```text
http://127.0.0.1:5000
```

---

## 🔗 Backend API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Loads the home page |
| POST | `/api/analyze` | Analyzes a message or URL |
| GET | `/api/history` | Retrieves recent analysis history |
| POST | `/api/report` | Generates a PDF security report |

---

## 🔍 Detection Methodology

ScamShield currently uses a **rule-based heuristic detection approach** rather than a trained machine learning model.

It checks for indicators such as:

- Urgency and pressure-related language.
- Requests involving OTPs, PINs, CVVs, and passwords.
- Suspicious financial and payment-related terms.
- Unexpected prizes, rewards, and lottery claims.
- Prompts to click links or transfer money.
- Suspicious URL shorteners and unusual domain extensions.
- Unencrypted HTTP links.
- Excessive capitalization and repeated punctuation.

Each detected indicator contributes a predefined weight to the overall risk score.

---

## 🔐 Security and Privacy

- Users should avoid submitting real passwords, OTPs, PINs, or other confidential information.
- The application stores recent analysis records in its SQLite database.
- The detection result is an initial risk assessment, not a definitive fraud verdict.
- Always verify suspicious communications through official websites or customer support channels.

---

## ⚠️ Limitations

- Detection depends on predefined patterns and rules.
- The system may produce false positives or false negatives.
- It does not currently use a trained machine learning model.
- It does not independently verify a website's reputation against live threat-intelligence databases.
- A Low Risk classification should not be treated as proof that a message or URL is safe.

---

## 🔮 Future Enhancements

- Integration with machine learning and NLP-based scam detection.
- Real-time URL reputation checking through trusted threat-intelligence APIs.
- Improved multilingual scam detection.
- Enhanced database management and persistent cloud storage.
- User authentication and personalized scan history.
- Improved detection accuracy through testing and evaluation.

---

## 👨‍💻 Project Information

**Project Name:** ScamShield – Smart Scam Message Detection System

**Repository:** [GitHub – ScamShield](https://github.com/shagunsingh020202-max/scam_shield)

**Project Category:** Cybersecurity / Web Application

**Backend:** Python Flask

**Frontend:** HTML, CSS, JavaScript

**Database:** SQLite

---

## 📜 Disclaimer

ScamShield is an educational and awareness-oriented security screening project. Its results are based on predefined heuristic rules and should not be considered a guarantee of fraud detection or website safety.

**Stay Alert. Stay Secure. Stay Protected. 🛡️**
