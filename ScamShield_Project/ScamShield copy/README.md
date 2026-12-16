# ScamShield — Message Safety Analyzer

A local educational web application that screens pasted messages and URLs for common scam warning signals.

## Features
- Message and URL screening
- Explainable heuristic risk score (0–100)
- Low / Medium / High risk bands
- Hindi and English warning phrase patterns
- URL warning checks (HTTP, common shorteners, unusual domain signals)
- SQLite analysis history
- Responsive dashboard

## Run on Windows
1. Install Python 3.10 or newer.
2. Extract this ZIP and open the `ScamShield` folder in VS Code.
3. Open the VS Code terminal.
4. Create and activate a virtual environment:

   ```powershell
   py -m venv venv
   .\venv\Scripts\activate
   ```

5. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

6. Start the application:

   ```powershell
   python app.py
   ```

7. Open `http://127.0.0.1:5000` in your browser.

## Demo
Click **Try sample**, then **Analyze message**. Try your own sample text and inspect the reasons and history.

## How the score works
The backend searches for configured patterns associated with urgency, credential requests, unexpected rewards, payment requests, and link-click prompts. It adds limited URL warning signals and caps the score at 100.

The labels are:
- 0–24: Low Risk
- 25–54: Medium Risk
- 55–100: High Risk

This is a transparent heuristic prototype, not a trained classifier, reputation service, or definitive fraud detector. A low score does not establish that a message is safe. URL checks are limited and do not visit the URL.

## Suggested viva explanation
"ScamShield is a web-based message safety screening prototype. The frontend sends text to a Flask API. The backend applies explainable NLP-style pattern matching and URL parsing, calculates a weighted risk score, and stores the result in SQLite. The dashboard displays the score, detected signals, recommendations, and recent scan history."

## Future enhancements
- Train and evaluate a machine-learning classifier on a labeled dataset
- Add sender/domain reputation feeds
- Add a browser extension and email integration
- Add multilingual NLP beyond keyword patterns
- Add user authentication and exportable reports

## Privacy
The application runs locally. Do not paste real OTPs, passwords, bank details, or other sensitive information into the demo.
