from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether
)
from reportlab.graphics.shapes import Drawing, Rect, String, Circle
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics import renderPDF
from reportlab.pdfgen import canvas
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from datetime import datetime
import os


RISK_COLORS = {
    'CRITICAL': colors.HexColor('#FF2D55'),
    'HIGH':     colors.HexColor('#FF9500'),
    'MEDIUM':   colors.HexColor('#FFCC00'),
    'LOW':      colors.HexColor('#34C759'),
    'NONE':     colors.HexColor('#34C759'),
}

BG_DARK    = colors.HexColor('#0A0E1A')
BG_CARD    = colors.HexColor('#111827')
ACCENT     = colors.HexColor('#00D4FF')
ACCENT2    = colors.HexColor('#7C3AED')
TEXT_LIGHT = colors.HexColor('#F9FAFB')
TEXT_DIM   = colors.HexColor('#9CA3AF')


class NumberedCanvas(canvas.Canvas):
    """Canvas that adds page numbers."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._page_count = 0

    def showPage(self):
        self._page_count += 1
        super().showPage()

    def save(self):
        # We don't know total pages ahead of time with this simple approach,
        # so just show the page number without total
        super().save()


class ReportGenerator:

    def generate(self, report_path, original_name, findings, summary):
        doc = SimpleDocTemplate(
            report_path,
            pagesize=A4,
            rightMargin=2*cm,
            leftMargin=2*cm,
            topMargin=2*cm,
            bottomMargin=2.5*cm,
        )

        story = []
        styles = self._build_styles()

        self._add_cover(story, styles, original_name, summary)
        story.append(Spacer(1, 0.5*cm))
        self._add_summary_cards(story, styles, summary)
        story.append(Spacer(1, 0.4*cm))

        if summary['types']:
            self._add_findings_table(story, styles, summary)
            story.append(Spacer(1, 0.4*cm))

        if findings:
            self._add_detail_section(story, styles, findings)
            story.append(Spacer(1, 0.4*cm))

        self._add_compliance_section(story, styles, summary)
        story.append(Spacer(1, 0.4*cm))
        self._add_footer_section(story, styles)

        def add_page_footer(canvas_obj, doc_obj):
            canvas_obj.saveState()
            canvas_obj.setFont('Helvetica', 7.5)
            canvas_obj.setFillColor(TEXT_DIM)
            canvas_obj.drawRightString(
                A4[0] - 2*cm, 1.2*cm,
                f'LOK RAKSHA Confidential Report  |  Page {doc_obj.page}'
            )
            canvas_obj.restoreState()

        doc.build(story, onFirstPage=add_page_footer, onLaterPages=add_page_footer)

    # ── Styles ───────────────────────────────────────────────────────────────

    def _build_styles(self):
        base = getSampleStyleSheet()
        return {
            'title': ParagraphStyle('title',
                fontName='Helvetica-Bold', fontSize=26,
                textColor=TEXT_LIGHT, leading=32, spaceAfter=4),
            'subtitle': ParagraphStyle('subtitle',
                fontName='Helvetica', fontSize=11,
                textColor=TEXT_DIM, leading=16, spaceAfter=2),
            'section': ParagraphStyle('section',
                fontName='Helvetica-Bold', fontSize=13,
                textColor=ACCENT, leading=18, spaceBefore=10, spaceAfter=6),
            'body': ParagraphStyle('body',
                fontName='Helvetica', fontSize=9,
                textColor=TEXT_LIGHT, leading=14),
            'small': ParagraphStyle('small',
                fontName='Helvetica', fontSize=8,
                textColor=TEXT_DIM, leading=12),
            'tag': ParagraphStyle('tag',
                fontName='Helvetica-Bold', fontSize=8,
                textColor=colors.white, leading=10),
        }

    # ── Cover ────────────────────────────────────────────────────────────────

    def _add_cover(self, story, styles, original_name, summary):
        risk = summary.get('risk_level', 'NONE')
        risk_color = RISK_COLORS.get(risk, RISK_COLORS['NONE'])

        # Header bar
        header_data = [[
            Paragraph('🛡️ LOK RAKSHA', ParagraphStyle('h',
                fontName='Helvetica-Bold', fontSize=20,
                textColor=ACCENT, leading=24)),
            Paragraph(
                f'Generated: {datetime.now().strftime("%d %B %Y, %H:%M")} IST',
                ParagraphStyle('ts', fontName='Helvetica', fontSize=8,
                               textColor=TEXT_DIM, leading=12, alignment=TA_RIGHT)
            )
        ]]
        header_table = Table(header_data, colWidths=[10*cm, 7*cm])
        header_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), BG_CARD),
            ('ROUNDEDCORNERS', [8]),
            ('PADDING', (0,0), (-1,-1), 12),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        story.append(header_table)
        story.append(Spacer(1, 0.5*cm))

        story.append(Paragraph('Privacy Intelligence Report', styles['title']))
        story.append(Paragraph(f'Document: <b>{original_name}</b>', styles['subtitle']))
        story.append(Spacer(1, 0.3*cm))
        story.append(HRFlowable(width='100%', thickness=1, color=ACCENT, spaceAfter=10))

        # Risk badge
        risk_data = [[
            Paragraph(f'RISK LEVEL', ParagraphStyle('rl',
                fontName='Helvetica-Bold', fontSize=9,
                textColor=TEXT_DIM, leading=12)),
            Paragraph(f'● {risk}', ParagraphStyle('rv',
                fontName='Helvetica-Bold', fontSize=14,
                textColor=risk_color, leading=18)),
        ]]
        risk_table = Table(risk_data, colWidths=[4*cm, 13*cm])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), BG_CARD),
            ('PADDING', (0,0), (-1,-1), 10),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('LEFTPADDING', (0,0), (0,-1), 16),
        ]))
        story.append(risk_table)
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph(summary.get('message', ''), styles['body']))

    # ── Summary cards ────────────────────────────────────────────────────────

    def _add_summary_cards(self, story, styles, summary):
        story.append(Paragraph('DETECTION OVERVIEW', styles['section']))

        total     = summary.get('total', 0)
        types     = summary.get('types', [])
        critical  = sum(1 for t in types if t['risk'] == 'CRITICAL')
        high      = sum(1 for t in types if t['risk'] == 'HIGH')
        medium    = sum(1 for t in types if t['risk'] == 'MEDIUM')

        def card(label, value, color):
            return [
                Paragraph(str(value), ParagraphStyle('cv',
                    fontName='Helvetica-Bold', fontSize=28,
                    textColor=color, leading=32, alignment=TA_CENTER)),
                Paragraph(label, ParagraphStyle('cl',
                    fontName='Helvetica', fontSize=8,
                    textColor=TEXT_DIM, leading=11, alignment=TA_CENTER)),
            ]

        cards_data = [[
            card('TOTAL PII FOUND', total, ACCENT),
            card('CRITICAL ITEMS', critical, RISK_COLORS['CRITICAL']),
            card('HIGH RISK ITEMS', high, RISK_COLORS['HIGH']),
            card('MEDIUM RISK', medium, RISK_COLORS['MEDIUM']),
        ]]

        flat = [[
            Table([card('TOTAL PII FOUND', total, ACCENT)]),
            Table([card('CRITICAL ITEMS', critical, RISK_COLORS['CRITICAL'])]),
            Table([card('HIGH RISK ITEMS', high, RISK_COLORS['HIGH'])]),
            Table([card('MEDIUM RISK', medium, RISK_COLORS['MEDIUM'])]),
        ]]

        card_table = Table(flat, colWidths=[4.2*cm]*4)
        card_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), BG_CARD),
            ('PADDING', (0,0), (-1,-1), 14),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('INNERGRID', (0,0), (-1,-1), 0.5, colors.HexColor('#1F2937')),
            ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor('#1F2937')),
        ]))
        story.append(card_table)

    # ── Findings table ───────────────────────────────────────────────────────

    def _add_findings_table(self, story, styles, summary):
        story.append(Paragraph('PII BREAKDOWN BY TYPE', styles['section']))

        headers = ['PII Type', 'Risk Level', 'Count', 'Why It Matters']
        rows = [headers]

        for t in summary.get('types', []):
            rows.append([
                t['label'],
                t['risk'],
                str(t['count']),
                t['why'][:80] + '...' if len(t['why']) > 80 else t['why'],
            ])

        col_w = [4*cm, 2.5*cm, 1.5*cm, 9*cm]
        table = Table(rows, colWidths=col_w, repeatRows=1)

        risk_color_map = {row[1]: RISK_COLORS.get(row[1], TEXT_DIM) for row in rows[1:]}

        ts = [
            ('BACKGROUND', (0,0), (-1,0), ACCENT2),
            ('TEXTCOLOR',  (0,0), (-1,0), colors.white),
            ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,-1), 8),
            ('BACKGROUND', (0,1), (-1,-1), BG_CARD),
            ('TEXTCOLOR',  (0,1), (-1,-1), TEXT_LIGHT),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [BG_CARD, colors.HexColor('#0F172A')]),
            ('GRID', (0,0), (-1,-1), 0.3, colors.HexColor('#1F2937')),
            ('PADDING', (0,0), (-1,-1), 8),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]

        for i, row in enumerate(rows[1:], start=1):
            risk = row[1]
            c = RISK_COLORS.get(risk, TEXT_DIM)
            ts.append(('TEXTCOLOR', (1, i), (1, i), c))
            ts.append(('FONTNAME',  (1, i), (1, i), 'Helvetica-Bold'))

        table.setStyle(TableStyle(ts))
        story.append(table)

    # ── Detail section ───────────────────────────────────────────────────────

    def _add_detail_section(self, story, styles, findings):
        story.append(Paragraph('DETECTED VALUES (SAMPLE)', styles['section']))
        story.append(Paragraph(
            'The following PII instances were detected and redacted from your document:',
            styles['small']
        ))
        story.append(Spacer(1, 0.2*cm))

        # Show max 20
        shown = findings[:20]
        rows = [['#', 'Type', 'Risk', 'Detected Value']]
        for i, f in enumerate(shown, 1):
            masked = self._mask_value(f['value'])
            rows.append([str(i), f['label'], f['risk'], masked])

        if len(findings) > 20:
            rows.append(['...', f'+ {len(findings)-20} more items redacted', '', ''])

        col_w = [0.8*cm, 4*cm, 2*cm, 10.2*cm]
        table = Table(rows, colWidths=col_w, repeatRows=1)
        ts = [
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1F2937')),
            ('TEXTCOLOR',  (0,0), (-1,0), ACCENT),
            ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE',   (0,0), (-1,-1), 8),
            ('BACKGROUND', (0,1), (-1,-1), BG_CARD),
            ('TEXTCOLOR',  (0,1), (-1,-1), TEXT_LIGHT),
            ('ROWBACKGROUNDS', (0,1), (-1,-1), [BG_CARD, colors.HexColor('#0F172A')]),
            ('GRID', (0,0), (-1,-1), 0.3, colors.HexColor('#1F2937')),
            ('PADDING', (0,0), (-1,-1), 6),
        ]
        for i, row in enumerate(rows[1:], start=1):
            if len(row) > 2 and row[2] in RISK_COLORS:
                c = RISK_COLORS[row[2]]
                ts.append(('TEXTCOLOR', (2, i), (2, i), c))
                ts.append(('FONTNAME',  (2, i), (2, i), 'Helvetica-Bold'))
        table.setStyle(TableStyle(ts))
        story.append(table)

    def _mask_value(self, value):
        """Partially mask a detected PII value for the report."""
        if len(value) <= 4:
            return '****'
        return value[:2] + '*' * (len(value) - 4) + value[-2:]

    # ── Compliance section ───────────────────────────────────────────────────

    def _add_compliance_section(self, story, styles, summary):
        story.append(Paragraph('COMPLIANCE & RECOMMENDATIONS', styles['section']))

        items = [
            ('DPDP Act 2023 (India)',
             'The Digital Personal Data Protection Act mandates protection of personal data including Aadhaar, PAN, and biometric identifiers.'),
            ('IT Act 2000',
             'Section 43A requires reasonable security practices for sensitive personal data.'),
            ('RBI Guidelines',
             'RBI mandates masking of account numbers, CVV, and UPI IDs in communications.'),
            ('Best Practice',
             'Never share unredacted identity documents over email, WhatsApp, or insecure channels.'),
        ]

        for title, desc in items:
            row = [[
                Paragraph(f'✦ {title}', ParagraphStyle('ct',
                    fontName='Helvetica-Bold', fontSize=9,
                    textColor=ACCENT, leading=13)),
                Paragraph(desc, styles['small'])
            ]]
            t = Table(row, colWidths=[4.5*cm, 12.5*cm])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,-1), BG_CARD),
                ('PADDING', (0,0), (-1,-1), 8),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ]))
            story.append(t)
            story.append(Spacer(1, 0.15*cm))

    # ── Footer ───────────────────────────────────────────────────────────────

    def _add_footer_section(self, story, styles):
        story.append(HRFlowable(width='100%', thickness=0.5, color=ACCENT2, spaceAfter=8))
        story.append(Paragraph(
            '🔒 This report was generated by LOK RAKSHA. All document data was processed in-memory '
            'and permanently deleted after download. No document content is stored or logged.',
            ParagraphStyle('footer', fontName='Helvetica', fontSize=7.5,
                           textColor=TEXT_DIM, leading=11, alignment=TA_CENTER)
        ))