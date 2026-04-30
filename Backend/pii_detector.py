import re
import os
import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageEnhance
import pytesseract
import fitz
from docx import Document

class PIIDetector:

    PATTERNS = {
        'aadhaar': {
            'regex': r'\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b',
            'label': 'Aadhaar Number', 'risk': 'CRITICAL',
            'why': 'Aadhaar is a government-issued biometric ID. Exposure leads to identity theft.'
        },
        'aadhaar_masked': {
            'regex': r'\b[Xx*]{4}[\s\-]?[Xx*]{4}[\s\-]?\d{4}\b',
            'label': 'Masked Aadhaar Number', 'risk': 'CRITICAL',
            'why': 'Even masked Aadhaar numbers can be combined with other PII for fraud.'
        },
        'pan': {
            'regex': r'\b[A-Z]{3}[ABCFGHLJPTF][A-Z]\d{4}[A-Z]\b',
            'label': 'PAN Card Number', 'risk': 'HIGH',
            'why': 'PAN is linked to all financial transactions. Misuse enables tax fraud.'
        },
        'driving_license': {
            'regex': r'\b(AP|AR|AS|BR|CG|GA|GJ|HR|HP|JH|JK|KA|KL|LA|LD|MH|ML|MN|MP|MZ|NL|OD|PB|PY|RJ|SK|TN|TS|TR|UK|UP|WB)\d{2}[\s\-]?\d{4}[\s\-]?\d{7}\b',
            'label': 'Driving License Number', 'risk': 'HIGH',
            'why': 'Driving license numbers can be used for identity fraud.'
        },
        'passport': {
            'regex': r'\b[A-Z][1-9]\d{6}\b',
            'label': 'Passport Number', 'risk': 'CRITICAL',
            'why': 'Passport numbers are primary travel identity documents.'
        },
        'phone': {
            'regex': r'(?<!\d)(\+91[\s\-]?)?[6-9]\d{9}(?!\d)',
            'label': 'Phone Number', 'risk': 'MEDIUM',
            'why': 'Phone numbers enable phishing and SIM-swap attacks.'
        },
        'email': {
            'regex': r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b',
            'label': 'Email Address', 'risk': 'MEDIUM',
            'why': 'Email addresses are used for phishing attacks.'
        },
        'dob': {
            'regex': r'\b(0?[1-9]|[12]\d|3[01])[\/\-\.](0?[1-9]|1[0-2])[\/\-\.](19|20)\d{2}\b',
            'label': 'Date of Birth', 'risk': 'MEDIUM',
            'why': 'Date of birth is used for identity verification and social engineering.'
        },
        'voter_id': {
            'regex': r'\b[A-Z]{3}\d{7}\b',
            'label': 'Voter ID', 'risk': 'HIGH',
            'why': 'Voter ID can be misused for impersonation.'
        },
        'gstin': {
            'regex': r'\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b',
            'label': 'GSTIN', 'risk': 'MEDIUM',
            'why': 'GSTIN leakage can enable tax fraud.'
        },
        'pincode': {
            'regex': r'\b[1-9][0-9]{5}\b',
            'label': 'PIN Code', 'risk': 'LOW',
            'why': 'PIN codes reveal location and aid fraud.'
        },
    }

    RISK_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}

    def detect_and_redact(self, input_path, ext, session_id, upload_folder):
        if ext in ['.png', '.jpg', '.jpeg']:
            return self._process_image(input_path, ext, session_id, upload_folder)
        elif ext == '.pdf':
            return self._process_pdf(input_path, session_id, upload_folder)
        elif ext == '.txt':
            return self._process_text(input_path, session_id, upload_folder)
        elif ext == '.docx':
            return self._process_docx(input_path, session_id, upload_folder)
        else:
            raise ValueError(f'Unsupported extension: {ext}')

    # ════════════════════════════════════════════════════════
    # IMAGE PREPROCESSING
    # ════════════════════════════════════════════════════════

    def _to_ocr_image(self, pil_image):
        """Convert PIL image to best OCR variant. Returns (ocr_pil, scale_x, scale_y)."""
        orig_w, orig_h = pil_image.size
        img = np.array(pil_image.convert('RGB'))
        bgr = cv2.cvtColor(img, cv2.COLOR_RGB2BGR)

        # Upscale to at least 2000px wide
        h, w = bgr.shape[:2]
        if w < 2000:
            scale = 2000.0 / w
            bgr = cv2.resize(bgr, (int(w * scale), int(h * scale)),
                             interpolation=cv2.INTER_CUBIC)

        proc_h, proc_w = bgr.shape[:2]
        sx = orig_w / proc_w
        sy = orig_h / proc_h

        grey = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        blurred = cv2.GaussianBlur(grey, (3, 3), 0)
        processed = cv2.adaptiveThreshold(
            blurred, 255,
            cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
            cv2.THRESH_BINARY, 31, 10
        )
        return Image.fromarray(processed), sx, sy

    def _ocr_full_text(self, pil_image):
        """Run OCR with multiple variants and PSM modes, return all text combined."""
        orig = np.array(pil_image.convert('RGB'))
        bgr = cv2.cvtColor(orig, cv2.COLOR_RGB2BGR)
        h, w = bgr.shape[:2]
        if w < 2000:
            bgr = cv2.resize(bgr, (int(w * 2000/w), int(h * 2000/w)),
                             interpolation=cv2.INTER_CUBIC)

        grey = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        blurred = cv2.GaussianBlur(grey, (3, 3), 0)

        variants = [
            Image.fromarray(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)),
            Image.fromarray(cv2.adaptiveThreshold(blurred, 255,
                cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 10)),
            Image.fromarray(cv2.threshold(grey, 0, 255,
                cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]),
            Image.fromarray(cv2.createCLAHE(clipLimit=3.0, tileGridSize=(8,8)).apply(grey)),
            Image.fromarray(cv2.fastNlMeansDenoising(grey, h=10)),
        ]

        parts = []
        for v in variants:
            for psm in ['--psm 6', '--psm 11', '--psm 3']:
                try:
                    t = pytesseract.image_to_string(v, config=f'{psm} --oem 3', lang='eng')
                    if t.strip():
                        parts.append(t)
                except Exception:
                    pass
        return '\n'.join(parts)

    # ════════════════════════════════════════════════════════
    # CORE: Find PII bounding boxes using tsv word data
    # ════════════════════════════════════════════════════════

    def _get_word_boxes(self, pil_image):
        """
        Returns list of dicts: {text, x1, y1, x2, y2} in ORIGINAL image coords.
        Uses the best preprocessed variant for box accuracy.
        """
        ocr_img, sx, sy = self._to_ocr_image(pil_image)

        try:
            data = pytesseract.image_to_data(
                ocr_img,
                output_type=pytesseract.Output.DICT,
                config='--psm 6 --oem 3',
                lang='eng'
            )
        except Exception as e:
            print(f"[BOX OCR ERROR] {e}")
            return []

        boxes = []
        n = len(data['text'])
        for i in range(n):
            word = str(data['text'][i]).strip()
            if not word:
                continue
            try:
                conf = int(data['conf'][i])
            except (ValueError, TypeError):
                conf = 0
            if conf < 5:
                continue

            # Map from preprocessed → original image coordinates
            x1 = max(0, int(data['left'][i] * sx) - 3)
            y1 = max(0, int(data['top'][i] * sy) - 3)
            x2 = int((data['left'][i] + data['width'][i]) * sx) + 3
            y2 = int((data['top'][i] + data['height'][i]) * sy) + 3
            boxes.append({'text': word, 'x1': x1, 'y1': y1, 'x2': x2, 'y2': y2})

        return boxes

    def _find_pii_boxes(self, word_boxes, findings):
        """
        Precisely match PII values to word bounding boxes.
        Uses exact sliding-window: combo must equal pii_norm exactly (no substring match).
        Returns list of (x1,y1,x2,y2) in original image coordinates.
        """
        redact_boxes = []

        for f in findings:
            pii_norm = re.sub(r'[\s\-\.:]', '', f['value']).lower()
            if not pii_norm:
                continue

            norm_words = [re.sub(r'[\s\-\.:]', '', b['text']).lower()
                          for b in word_boxes]

            matched = False
            # Pass 1: try exact match across 1–4 consecutive words
            for start in range(len(word_boxes)):
                combo = ''
                for end in range(start, min(start + 5, len(word_boxes))):
                    combo += norm_words[end]

                    # Stop growing if combo already exceeds PII length
                    if len(combo) > len(pii_norm):
                        break

                    # Exact match only — no substring
                    if combo == pii_norm:
                        # Only include words from start..end (tight box)
                        x1 = min(word_boxes[j]['x1'] for j in range(start, end + 1))
                        y1 = min(word_boxes[j]['y1'] for j in range(start, end + 1))
                        x2 = max(word_boxes[j]['x2'] for j in range(start, end + 1))
                        y2 = max(word_boxes[j]['y2'] for j in range(start, end + 1))
                        pad = 4
                        redact_boxes.append((x1 - pad, y1 - pad, x2 + pad, y2 + pad))
                        matched = True
                        break
                if matched:
                    # Reset to find duplicate occurrences (same PII appears multiple times)
                    matched = False

            # Pass 2: fallback — single word contains the full PII (e.g. "50982813845")
            if not redact_boxes or all(
                not (re.sub(r'[\s\-\.:]', '', b['text']).lower() == pii_norm)
                for b in word_boxes
            ):
                for b in word_boxes:
                    w = re.sub(r'[\s\-\.:]', '', b['text']).lower()
                    if pii_norm in w and len(w) <= len(pii_norm) + 4:
                        pad = 4
                        redact_boxes.append((
                            b['x1'] - pad, b['y1'] - pad,
                            b['x2'] + pad, b['y2'] + pad
                        ))

        # Deduplicate by position bucket
        seen = set()
        unique = []
        for b in redact_boxes:
            key = (b[0] // 8, b[1] // 8, b[2] // 8, b[3] // 8)
            if key not in seen:
                seen.add(key)
                unique.append(b)

        print(f"[PRECISE BOXES] {unique}")
        return unique

    def _draw_redaction_boxes(self, pil_image, boxes):
        """Draw solid black rectangles over the given boxes on the image."""
        img = pil_image.copy().convert('RGB')
        iw, ih = img.size

        if not boxes:
            print("[REDACT] No boxes to draw — returning original image")
            return img

        draw = ImageDraw.Draw(img)
        for (x1, y1, x2, y2) in boxes:
            x1 = max(0, x1)
            y1 = max(0, y1)
            x2 = min(iw, x2)
            y2 = min(ih, y2)
            if x2 > x1 and y2 > y1:
                # Solid black fill
                draw.rectangle([x1, y1, x2, y2], fill=(0, 0, 0))
                print(f"[REDACT BOX DRAWN] ({x1},{y1}) → ({x2},{y2})")

        return img

    # ════════════════════════════════════════════════════════
    # TEXT / PII SCAN
    # ════════════════════════════════════════════════════════

    def _normalise(self, text):
        text = re.sub(r'(\d{4})\s{2,}(\d{4})\s{2,}(\d{4})', r'\1 \2 \3', text)
        for ch in ['\u2013', '\u2014', '\u2212']:
            text = text.replace(ch, '-')
        return text

    def _scan_text(self, text):
        findings = []
        seen = set()
        text = self._normalise(text)
        for key, meta in self.PATTERNS.items():
            for m in re.finditer(meta['regex'], text, re.IGNORECASE):
                val = m.group().strip()
                dk = (key, val)
                if dk in seen:
                    continue
                seen.add(dk)
                findings.append({
                    'type': key, 'label': meta['label'],
                    'value': val, 'start': m.start(), 'end': m.end(),
                    'risk': meta['risk'], 'why': meta['why']
                })
        findings.sort(key=lambda x: x['start'])
        return findings

    def _redact_text_str(self, text, findings):
        result = text
        for f in reversed(findings):
            result = (result[:f['start']]
                      + f'[{f["label"].upper().replace(" ","_")} REDACTED]'
                      + result[f['end']:])
        return result

    def _build_summary(self, findings):
        if not findings:
            return {'total': 0, 'types': [], 'risk_level': 'NONE',
                    'message': 'No PII detected in this document. It appears safe to share.'}
        tc = {}
        for f in findings:
            l = f['label']
            if l not in tc:
                tc[l] = {'count': 0, 'risk': f['risk'], 'why': f['why']}
            tc[l]['count'] += 1
        hr = min(findings, key=lambda x: self.RISK_ORDER.get(x['risk'], 99))['risk']
        types = sorted(
            [{'label': l, 'count': v['count'], 'risk': v['risk'], 'why': v['why']}
             for l, v in tc.items()],
            key=lambda x: self.RISK_ORDER.get(x['risk'], 99)
        )
        msgs = {
            'CRITICAL': f'🚨 {len(findings)} critical PII items found. This document must NOT be shared without redaction.',
            'HIGH':     f'⚠️ {len(findings)} high-risk PII items detected.',
            'MEDIUM':   f'📋 {len(findings)} moderate-risk PII items found. Redaction recommended.',
            'LOW':      f'ℹ️ {len(findings)} low-risk items detected.',
        }
        return {'total': len(findings), 'types': types,
                'risk_level': hr, 'message': msgs.get(hr, 'PII detected.')}

    # ════════════════════════════════════════════════════════
    # FILE PROCESSORS
    # ════════════════════════════════════════════════════════

    def _process_image(self, input_path, ext, session_id, upload_folder):
        pil_img = Image.open(input_path).convert('RGB')

        # 1. OCR full text (multi-variant for best detection)
        full_text = self._ocr_full_text(pil_img)
        print(f"\n[OCR TEXT SAMPLE]\n{full_text[:800]}\n[/OCR]\n")

        # 2. Detect PII in text
        findings = self._scan_text(full_text)
        print(f"[FINDINGS] {[(f['label'], f['value']) for f in findings]}\n")

        # 3. Get word-level bounding boxes (single best variant, mapped to original)
        word_boxes = self._get_word_boxes(pil_img)
        print(f"[WORD BOXES COUNT] {len(word_boxes)}")

        # 4. Match PII values to bounding boxes
        boxes = self._find_pii_boxes(word_boxes, findings)
        print(f"[PII BOXES TO REDACT] {boxes}\n")

        # 5. Draw solid black rectangles
        redacted_img = self._draw_redaction_boxes(pil_img, boxes)

        output_path = os.path.join(upload_folder, f"{session_id}_redacted{ext}")
        redacted_img.save(output_path, quality=95)
        print(f"[SAVED] {output_path}\n")

        summary = self._build_summary(findings)
        return {'output_path': output_path, 'findings': findings,
                'summary': summary, 'redacted_count': len(findings)}

    def _process_pdf(self, input_path, session_id, upload_folder):
        import io
        doc = fitz.open(input_path)
        all_findings = []

        for page_num, page in enumerate(doc):
            # Always render page to image and use OCR for detection + redaction
            # This handles both text PDFs and scanned PDFs uniformly
            pix = page.get_pixmap(matrix=fitz.Matrix(3, 3))  # 3x for high quality
            pil_img = Image.open(io.BytesIO(pix.tobytes('png')))
            page_w, page_h = page.rect.width, page.rect.height
            img_w, img_h = pil_img.size

            # Scale factors: image pixels → PDF points
            scale_x = page_w / img_w
            scale_y = page_h / img_h

            # OCR the rendered image
            full_text = self._ocr_full_text(pil_img)
            print(f"[PDF page {page_num} OCR sample] {full_text[:400]}")

            findings = self._scan_text(full_text)
            all_findings.extend(findings)
            print(f"[PDF page {page_num} findings] {[(f['label'], f['value']) for f in findings]}")

            if findings:
                # Get word boxes on the rendered image
                word_boxes = self._get_word_boxes(pil_img)
                # Find pixel boxes for PII
                pixel_boxes = self._find_pii_boxes(word_boxes, findings)
                print(f"[PDF page {page_num} pixel boxes] {pixel_boxes}")

                for (x1, y1, x2, y2) in pixel_boxes:
                    # Convert image pixel coords → PDF point coords
                    pdf_x1 = x1 * scale_x
                    pdf_y1 = y1 * scale_y
                    pdf_x2 = x2 * scale_x
                    pdf_y2 = y2 * scale_y
                    rect = fitz.Rect(pdf_x1 - 2, pdf_y1 - 2, pdf_x2 + 2, pdf_y2 + 2)
                    page.add_redact_annot(rect, fill=(0, 0, 0))
                    print(f"[PDF REDACT RECT] {rect}")

                page.apply_redactions()

        output_path = os.path.join(upload_folder, f"{session_id}_redacted.pdf")
        doc.save(output_path, garbage=4, deflate=True)
        doc.close()
        summary = self._build_summary(all_findings)
        return {'output_path': output_path, 'findings': all_findings,
                'summary': summary, 'redacted_count': len(all_findings)}

    def _process_text(self, input_path, session_id, upload_folder):
        with open(input_path, 'r', encoding='utf-8', errors='ignore') as f:
            text = f.read()
        findings = self._scan_text(text)
        redacted = self._redact_text_str(text, findings)
        output_path = os.path.join(upload_folder, f"{session_id}_redacted.txt")
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(redacted)
        summary = self._build_summary(findings)
        return {'output_path': output_path, 'findings': findings,
                'summary': summary, 'redacted_count': len(findings)}

    def _process_docx(self, input_path, session_id, upload_folder):
        doc = Document(input_path)
        all_findings = []
        for para in doc.paragraphs:
            text = para.text
            findings = self._scan_text(text)
            all_findings.extend(findings)
            if findings:
                redacted = self._redact_text_str(text, findings)
                for run in para.runs:
                    run.text = ''
                if para.runs:
                    para.runs[0].text = redacted
                else:
                    para.add_run(redacted)
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for para in cell.paragraphs:
                        text = para.text
                        findings = self._scan_text(text)
                        all_findings.extend(findings)
                        if findings:
                            redacted = self._redact_text_str(text, findings)
                            for run in para.runs:
                                run.text = ''
                            if para.runs:
                                para.runs[0].text = redacted
        output_path = os.path.join(upload_folder, f"{session_id}_redacted.docx")
        doc.save(output_path)
        summary = self._build_summary(all_findings)
        return {'output_path': output_path, 'findings': all_findings,
                'summary': summary, 'redacted_count': len(all_findings)}