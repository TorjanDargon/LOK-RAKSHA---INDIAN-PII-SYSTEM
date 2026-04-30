from flask import Flask, request, jsonify, send_file, after_this_request
from flask_cors import CORS
import os
import uuid
import threading
import time
import json
from pii_detector import PIIDetector
from report_generator import ReportGenerator

app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

detector = PIIDetector()
reporter = ReportGenerator()

# In-memory session store
sessions = {}

def cleanup_session(session_id, delay=60):
    """Delete session files after delay seconds."""
    def _cleanup():
        time.sleep(delay)
        session = sessions.pop(session_id, None)
        if session:
            for key in ['input_path', 'output_path', 'report_path']:
                path = session.get(key)
                if path and os.path.exists(path):
                    try:
                        os.remove(path)
                    except Exception:
                        pass
    t = threading.Thread(target=_cleanup, daemon=True)
    t.start()


@app.route('/api/upload', methods=['POST'])
def upload_document():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'Empty filename'}), 400

    allowed_extensions = {'.pdf', '.png', '.jpg', '.jpeg', '.txt', '.docx'}
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in allowed_extensions:
        return jsonify({'error': f'Unsupported file type: {ext}'}), 400

    session_id = str(uuid.uuid4())
    input_path = os.path.join(UPLOAD_FOLDER, f"{session_id}_input{ext}")
    file.save(input_path)

    sessions[session_id] = {
        'input_path': input_path,
        'original_name': file.filename,
        'ext': ext,
        'status': 'uploaded'
    }

    return jsonify({
        'session_id': session_id,
        'filename': file.filename,
        'message': 'File uploaded successfully'
    })


@app.route('/api/analyze/<session_id>', methods=['GET'])
def analyze_document(session_id):
    session = sessions.get(session_id)
    if not session:
        return jsonify({'error': 'Session not found'}), 404

    input_path = session['input_path']
    ext = session['ext']

    try:
        result = detector.detect_and_redact(input_path, ext, session_id, UPLOAD_FOLDER)
        sessions[session_id].update({
            'output_path': result['output_path'],
            'findings': result['findings'],
            'summary': result['summary'],
            'status': 'redacted'
        })

        # Generate report
        report_path = os.path.join(UPLOAD_FOLDER, f"{session_id}_report.pdf")
        reporter.generate(
            report_path=report_path,
            original_name=session['original_name'],
            findings=result['findings'],
            summary=result['summary']
        )
        sessions[session_id]['report_path'] = report_path

        # Sanitize findings to ensure JSON serializable
        safe_findings = [
            {k: str(v) if not isinstance(v, (str, int, float, bool, type(None))) else v
             for k, v in f.items()}
            for f in result['findings']
        ]
        safe_summary = {
            'total': int(result['summary'].get('total', 0)),
            'risk_level': str(result['summary'].get('risk_level', 'NONE')),
            'message': str(result['summary'].get('message', '')),
            'types': [
                {k: (int(v) if isinstance(v, int) else str(v))
                 for k, v in t.items()}
                for t in result['summary'].get('types', [])
            ]
        }

        import json
        # Test serializability before returning
        json.dumps({'findings': safe_findings, 'summary': safe_summary})

        return jsonify({
            'session_id': session_id,
            'findings': safe_findings,
            'summary': safe_summary,
            'redacted_count': int(result['redacted_count'])
        })
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/download/<session_id>/<file_type>', methods=['GET'])
def download_file(session_id, file_type):
    session = sessions.get(session_id)
    if not session:
        return jsonify({'error': 'Session not found or already deleted'}), 404

    if file_type == 'redacted':
        path = session.get('output_path')
        download_name = f"redacted_{session['original_name']}"
    elif file_type == 'report':
        path = session.get('report_path')
        download_name = f"pii_report_{session_id[:8]}.pdf"
    else:
        return jsonify({'error': 'Invalid file type'}), 400

    if not path or not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 404

    cleanup_session(session_id, delay=5)

    response = send_file(
        path,
        as_attachment=True,
        download_name=download_name,
        mimetype='application/octet-stream'
    )
    response.headers['Content-Disposition'] = f'attachment; filename="{download_name}"'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.route('/api/session/<session_id>', methods=['DELETE'])
def delete_session(session_id):
    cleanup_session(session_id, delay=0)
    return jsonify({'message': 'Session deleted'})


@app.route('/api/chat', methods=['POST'])
def chat():
    """AI assistant — powered by Anthropic API for full NLP understanding."""
    data = request.get_json()
    message = data.get('message', '')
    context = data.get('context', {})
    history = data.get('history', [])  # [{role, content}, ...]
    session_id = context.get('session_id')

    # Build document context from session findings if available
    doc_context = _build_doc_context(session_id)

    try:
        reply = _call_claude(message, history, context, doc_context)
    except Exception as e:
        print(f"[CLAUDE API ERROR] {e}")
        reply = _fallback_response(message, context)

    return jsonify({'reply': reply})


def _build_doc_context(session_id):
    """Build a rich text summary of what was found in the document."""
    if not session_id:
        return None
    session = sessions.get(session_id)
    if not session or session.get('status') != 'redacted':
        return None

    summary = session.get('summary', {})
    findings = session.get('findings', [])
    original_name = session.get('original_name', 'Unknown')

    if not summary or not findings:
        return None

    lines = [f"Document analyzed: {original_name}"]
    lines.append(f"Overall risk level: {summary.get('risk_level', 'UNKNOWN')}")
    lines.append(f"Total PII items found: {summary.get('total', 0)}")
    lines.append("")
    lines.append("PII types detected:")
    for t in summary.get('types', []):
        lines.append(f"  - {t['label']}: {t['count']} instance(s), Risk: {t['risk']}")
        lines.append(f"    Reason: {t['why']}")

    lines.append("")
    lines.append("Individual findings (values partially masked for privacy):")
    seen = set()
    for f in findings[:30]:  # cap at 30
        label = f['label']
        val = f['value']
        # Partially mask the value for the context
        masked = val[:2] + '*' * max(0, len(val) - 4) + val[-2:] if len(val) > 4 else '****'
        key = (label, masked)
        if key not in seen:
            seen.add(key)
            lines.append(f"  - {label}: {masked} (Risk: {f['risk']})")

    return ''.join(lines)


def _call_claude(message, history, context, doc_context):
    """Call the Anthropic API with full conversation history and document context."""
    import urllib.request
    import json as json_lib

    status = context.get('status', 'idle')
    filename = context.get('filename', '')

    system_prompt = """You are Aria, an expert AI privacy assistant embedded in PII Shield — a document redaction tool for Indian users.

Your expertise covers:
- Indian privacy laws: DPDP Act 2023, IT Act 2000 (Section 43A, 66, 72A), Aadhaar Act 2016, PAN regulations
- International frameworks: GDPR, ISO 27001, SOC 2
- RBI data security guidelines for financial data
- UIDAI regulations for Aadhaar handling
- All types of Indian PII: Aadhaar, PAN, Driving License, Passport, Voter ID, GSTIN, UPI, bank details

Your personality:
- Knowledgeable, precise, and professional but friendly
- Always cite specific laws, sections, and penalties when explaining why something was redacted
- Give practical, actionable answers
- Use markdown formatting: **bold** for key terms, bullet points for lists
- Keep responses concise but complete — never vague

When a user asks about a specific PII type found in their document:
1. Explain exactly what it is and why it's sensitive
2. Cite the specific law/regulation it falls under with section numbers
3. Explain the real-world risk if exposed
4. Mention the legal penalty for mishandling it
5. Give a practical recommendation

Current tool status: """ + status + """
Document being processed: """ + (filename or 'None') + """
"""

    if doc_context:
        system_prompt += f"""
=== DOCUMENT ANALYSIS RESULTS ===
{doc_context}
=== END RESULTS ===

The user may ask questions about why specific items were redacted, what laws apply, or what the risks are. Answer based on the actual findings above.
"""

    # Build messages array with history
    messages = []
    for h in history[-10:]:  # last 10 turns for context window efficiency
        role = h.get('role', 'user')
        content = h.get('content', '')
        if role in ('user', 'assistant') and content:
            messages.append({'role': role, 'content': content})

    messages.append({'role': 'user', 'content': message})

    payload = json_lib.dumps({
        'model': 'claude-sonnet-4-20250514',
        'max_tokens': 1024,
        'system': system_prompt,
        'messages': messages
    }).encode('utf-8')

    req = urllib.request.Request(
        'https://api.anthropic.com/v1/messages',
        data=payload,
        headers={
            'Content-Type': 'application/json',
            'anthropic-version': '2023-06-01',
            'x-api-key': os.environ.get('ANTHROPIC_API_KEY', '')
        },
        method='POST'
    )

    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json_lib.loads(resp.read().decode('utf-8'))

    return result['content'][0]['text']


def _fallback_response(message, context):
    """Simple fallback if Claude API is unavailable."""
    msg = message.lower()
    status = context.get('status', 'idle')
    if any(g in msg for g in ['hi', 'hello', 'hey']):
        return "👋 Hi! I'm Aria. Upload a document and I'll help you protect your PII. (Note: AI responses are limited — set ANTHROPIC_API_KEY for full intelligence.)"
    if 'aadhaar' in msg or 'aadhar' in msg:
        return "🪪 **Aadhaar** is protected under the **Aadhaar Act 2016** and **DPDP Act 2023**. Unauthorised sharing can result in imprisonment up to 3 years and fines up to ₹10 lakh under Section 29 of the Aadhaar Act."
    if 'pan' in msg:
        return "💳 **PAN** is regulated by the **Income Tax Act 1961**. Misuse can lead to tax fraud. Under IT Act Section 43A, negligent handling of sensitive personal data is punishable."
    if 'dob' in msg or 'date of birth' in msg or 'birth' in msg:
        return "📅 **Date of Birth** is classified as sensitive personal data under the **DPDP Act 2023**. Combined with other PII, it enables identity theft and account takeover."
    if status == 'redacted':
        return "✅ Redaction complete! Ask me why any specific PII was redacted or what laws apply. Set ANTHROPIC_API_KEY in your environment for full AI responses."
    return "I'm here to help! Set the **ANTHROPIC_API_KEY** environment variable to unlock full AI-powered responses. I can then answer any question about your document's PII findings."


if __name__ == '__main__':
    app.run(debug=True, port=5000)