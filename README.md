# 🛡️ LOK RAKSHA — Document Privacy Protector

A full-stack web application that detects and redacts Personally Identifiable Information (PII)
from documents (PDF, images, DOCX, TXT), generates a privacy report, and auto-deletes all files
after download.

---

## 📁 Folder Structure

```
pii-shield/
├── backend/
│   ├── app.py              # Flask server
│   ├── pii_detector.py     # PII detection & redaction
│   ├── report_generator.py # PDF report generation
│   ├── requirements.txt    # Python dependencies
│   └── uploads/            # Temp folder (auto-managed)
│
├── frontend/
│   ├── index.html          # Main UI
│   ├── style.css           # Styling
│   └── app.js              # Frontend logic
│
└── README.md
```

---

## 🚀 Setup & Run

### Step 1 — Install system dependencies

**Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install -y tesseract-ocr tesseract-ocr-eng
```

**macOS:**
```bash
brew install tesseract
```

**Windows:**
Download and install from: https://github.com/UB-Mannheim/tesseract/wiki

---

### Step 2 — Set up Python backend

```bash
cd pii-shield/backend
python -m venv venv

# Activate
source venv/bin/activate       # Linux/macOS
# OR
venv\Scripts\activate          # Windows

pip install -r requirements.txt
```

---

### Step 3 — Run the backend

```bash
# From inside pii-shield/backend/ with venv active:
python app.py
```

Server starts at: **http://localhost:5000**

---

### Step 4 — Open the frontend

Open `pii-shield/frontend/index.html` in your browser.

**Recommended:** Use VS Code Live Server extension, or serve with Python:
```bash
cd pii-shield/frontend
python -m http.server 3000
```
Then visit: **http://localhost:3000**

---

## 🔍 PII Types Detected

| Type               | Risk     | Example                        |
|--------------------|----------|--------------------------------|
| Aadhaar Number     | CRITICAL | 1234 5678 9012                 |
| PAN Card           | HIGH     | ABCDE1234F                     |
| Driving License    | HIGH     | MH01 2011 0012345              |
| Passport Number    | CRITICAL | A1234567                       |
| Phone Number       | MEDIUM   | +91 98765 43210                |
| Email Address      | MEDIUM   | name@example.com               |
| Date of Birth      | MEDIUM   | 01/01/1990                     |
| Bank Account       | HIGH     | 123456789012                   |
| UPI ID             | MEDIUM   | name@upi                       |
| Voter ID           | HIGH     | ABC1234567                     |
| IFSC Code          | LOW      | SBIN0001234                    |
| GSTIN              | MEDIUM   | 27ABCDE1234F1Z5                |

---

## 🔒 Privacy & Security

- ✅ Files processed **in-memory** — never persisted to any database
- ✅ Unique session ID per upload — no cross-contamination
- ✅ All files **auto-deleted 60 seconds** after download
- ✅ Manual "Clear Session" option available
- ✅ No document contents logged

---

## 📋 Compliance

- DPDP Act 2023 (India)
- IT Act 2000, Section 43A
- RBI Data Security Guidelines

---

## 🛠️ Tech Stack

| Layer    | Technology                          |
|----------|-------------------------------------|
| Frontend | HTML5, CSS3, Vanilla JS             |
| Backend  | Python 3.10+, Flask                 |
| OCR      | Tesseract via pytesseract           |
| PDF      | PyMuPDF (fitz)                      |
| DOCX     | python-docx                         |
| Reports  | ReportLab                           |
| Images   | Pillow                              |
