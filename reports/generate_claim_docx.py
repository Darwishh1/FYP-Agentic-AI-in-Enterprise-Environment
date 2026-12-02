from pathlib import Path
import docx
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import parse_xml, OxmlElement
from docx.oxml.ns import nsdecls, qn

ROOT = Path(__file__).resolve().parent.parent
LOGO_PATH = ROOT / "reports" / "ucsi_logo.png"
DOCX_OUT = ROOT / "reports" / "FYP_B_Financial_Support_Justification_RM300.docx"
PDF_OUT = ROOT / "reports" / "FYP_B_Financial_Support_Justification_RM300.pdf"

doc = Document()

# Set margins to fit cleanly on 1 single page
for sec in doc.sections:
    sec.top_margin = Inches(0.45)
    sec.bottom_margin = Inches(0.45)
    sec.left_margin = Inches(0.65)
    sec.right_margin = Inches(0.65)

def set_cell_border(cell, **kwargs):
    """
    kwargs: top, bottom, left, right
    values: dict(sz=12, val='single', color='0F2942')
    """
    tcPr = cell._tc.get_or_add_tcPr()
    tcBorders = parse_xml(r'<w:tcBorders {}/>'.format(nsdecls('w')))
    for border_name, border_props in kwargs.items():
        tag = f'w:{border_name}'
        attrs = ' '.join([f'w:{k}="{v}"' for k, v in border_props.items()])
        element = parse_xml(f'<{tag} {nsdecls("w")} {attrs}/>')
        tcBorders.append(element)
    tcPr.append(tcBorders)

# 1. Header with UCSI Logo (2-Column borderless table)
hdr_table = doc.add_table(rows=1, cols=2)
hdr_table.alignment = WD_TABLE_ALIGNMENT.CENTER
hdr_cells = hdr_table.rows[0].cells
hdr_cells[0].width = Inches(1.25)
hdr_cells[1].width = Inches(5.75)
hdr_cells[0].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
hdr_cells[1].vertical_alignment = WD_ALIGN_VERTICAL.CENTER

# Add Logo in left cell
p_logo = hdr_cells[0].paragraphs[0]
p_logo.paragraph_format.space_after = Pt(0)
p_logo.paragraph_format.space_before = Pt(0)
if LOGO_PATH.exists():
    p_logo.add_run().add_picture(str(LOGO_PATH), width=Inches(1.15))

# Add University / Faculty text in right cell
p_univ = hdr_cells[1].paragraphs[0]
p_univ.paragraph_format.space_after = Pt(0)
p_univ.paragraph_format.space_before = Pt(0)
p_univ.paragraph_format.line_spacing = 1.15

r1 = p_univ.add_run('UCSI UNIVERSITY KUALA LUMPUR CAMPUS\n')
r1.bold = True
r1.font.name = 'Calibri'
r1.font.size = Pt(13)
r1.font.color.rgb = RGBColor(0x8B, 0x1E, 0x22) # UCSI Red accent

r2 = p_univ.add_run('Faculty of Engineering, Technology and Built Environment\n')
r2.bold = True
r2.font.name = 'Calibri'
r2.font.size = Pt(10.5)
r2.font.color.rgb = RGBColor(0x0F, 0x29, 0x42) # Deep Navy

r3 = p_univ.add_run('Department of Electrical & Electronics Engineering · Final Year Project B (FYP B)')
r3.font.name = 'Calibri'
r3.font.size = Pt(9.5)
r3.font.color.rgb = RGBColor(0x55, 0x55, 0x55)

# Thin separator line
p_sep = doc.add_paragraph()
p_sep.paragraph_format.space_before = Pt(2)
p_sep.paragraph_format.space_after = Pt(5)
p_sep_run = p_sep.add_run()
p_sep_border = parse_xml(r'<w:pBdr {}><w:bottom w:val="single" w:sz="12" w:space="1" w:color="0F2942"/></w:pBdr>'.format(nsdecls('w')))
p_sep._p.get_or_add_pPr().append(p_sep_border)

# Document Main Title
p_title = doc.add_paragraph()
p_title.paragraph_format.space_before = Pt(0)
p_title.paragraph_format.space_after = Pt(2)
r_title = p_title.add_run('Research Consumables Justification — Cloud API Tokens (RM 300.00)')
r_title.bold = True
r_title.font.name = 'Calibri'
r_title.font.size = Pt(12.0)
r_title.font.color.rgb = RGBColor(0x0F, 0x29, 0x42)

# Metadata banner card
meta_box = doc.add_table(rows=1, cols=1)
meta_box.alignment = WD_TABLE_ALIGNMENT.CENTER
cell_box = meta_box.rows[0].cells[0]
cell_box.width = Inches(7.2)
cell_box._tc.get_or_add_tcPr().append(parse_xml(r'<w:shd {} w:fill="F4F6F9"/>'.format(nsdecls('w'))))
set_cell_border(cell_box, left=dict(sz=24, val='single', color='0F2942'))

p_m = cell_box.paragraphs[0]
p_m.paragraph_format.space_before = Pt(1.5)
p_m.paragraph_format.space_after = Pt(1.5)
p_m.paragraph_format.line_spacing = 1.12
r_m = p_m.add_run(
    'Student: Mahmoud Ashraf Mahmoud (ID: 1002058863)   |   Programme: B.Eng (Hons) Computer Engineering (AI)\n'
    'Supervisor: Assoc. Prof. Ir. Ts. Dr. Chow Li Sze   |   Project: Agentic AI Security Monitor for Multi-Agent LLM Systems\n'
    'Entitlement Policy: Faculty FYP Handbook (Rev. 2025), Section 4.2.2 (Claiming Method)   |   Date: 16 Nov 2026'
)
r_m.font.name = 'Calibri'
r_m.font.size = Pt(8.5)
r_m.font.color.rgb = RGBColor(0x2D, 0x37, 0x48)

def add_heading(text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(4.5)
    p.paragraph_format.space_after = Pt(1.0)
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    r.bold = True
    r.font.name = 'Calibri'
    r.font.size = Pt(9.8)
    r.font.color.rgb = RGBColor(0x0F, 0x29, 0x42)
    return p

def add_body(text):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(1.0)
    p.paragraph_format.line_spacing = 1.08
    r = p.add_run(text)
    r.font.name = 'Calibri'
    r.font.size = Pt(8.6)
    return p

# 1. Purpose of Request
add_heading('1. Purpose of Request')
add_body('Under Section 4.2.2 (Claiming Method) of the Faculty of Engineering FYP Handbook (Revision 2025), undergraduate students in FYP B are entitled to financial support of up to RM 300.00 throughout their project for the cost of consumable items in conducting research, submitted prior to the Week 10 deadline.')
add_body('This application requests approval for RM 300.00 (approx. $67.00 USD) for Google Gemini Cloud API inference tokens as experimental research consumables to validate Layer 4 (Semantic Intent Judge) of the security monitor against real-world benchmark datasets.')

# 2. Definitional Case
add_heading('2. Why API Tokens are Research Consumables in Computer Engineering')
add_body('In mechanical/electronic engineering, consumables consist of components, copper boards, and sensors that are expended during experiments. In Computer Engineering (Artificial Intelligence):')
add_body('• Foundation models cannot run locally on student workstation hardware due to parameter scale and VRAM limits.\n• API tokens are single-use digital consumables: each forward pass evaluating an agent\'s tool call permanently depletes an allocation of tokens that cannot be reused or recovered.\n• Without live tokens, the thesis is restricted to offline synthetic fixtures, which is insufficient for an honours-level research contribution.')

# 3. Research Workload
add_heading('3. Research Workload Funded by the Tokens')
add_body('The monitor has completed Layers 1–3 (Isolation Forest, LSTM Autoencoder, and Policy Engine) with 203 passing offline tests. Layer 4 (Semantic Judge) evaluates whether an agent\'s tool arguments match user intent. The tokens will directly fund:')
add_body('1. AgentDojo Benchmark (ETH Zurich): Evaluating indirect prompt-injection detection across 3,721 real tool-calling traces.\n2. CERT r4.2 Insider Threat Dataset: Activity anomaly evaluation across multi-day employee workstation logs.\n3. Interactive Multi-Agent Demonstrations: Bounded live evaluation runs in the project web interface.')

# 4. EAC / CLO Table
add_heading('4. Direct Alignment with Grading Rubrics (Course Learning Outcomes)')
t_clo = doc.add_table(rows=4, cols=4)
t_clo.alignment = WD_TABLE_ALIGNMENT.CENTER
col_widths = [Inches(1.8), Inches(0.6), Inches(0.6), Inches(4.2)]
clo_headers = ['Course Learning Outcome (CLO)', 'PLO', 'Weight', 'Relevance to API Token Expenditure']
for j, h in enumerate(clo_headers):
    c = t_clo.rows[0].cells[j]
    c.width = col_widths[j]
    p = c.paragraphs[0]
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(1)
    r = p.add_run(h)
    r.bold = True
    r.font.size = Pt(8.0)
    r.font.name = 'Calibri'
    c._tc.get_or_add_tcPr().append(parse_xml(r'<w:shd {} w:fill="E9EEF4"/>'.format(nsdecls('w'))))

clo_data = [
    ('CLO 5: Tool Usage', 'PLO 5', '5%', 'Demonstrates proper and excellent application of state-of-the-art foundation models via Google GenAI SDK.'),
    ('CLO 4: Investigation', 'PLO 4', '10%', 'Demands empirical experimental validation and quantitative detection metrics rather than mock simulations.'),
    ('CLO 9: Project Management & Finance', 'PLO 10', '3%', 'Directly demonstrates economic consideration, token optimization, and cost-per-check engineering management.')
]
for i, rdata in enumerate(clo_data):
    row = t_clo.rows[i+1]
    for j, val in enumerate(rdata):
        c = row.cells[j]
        c.width = col_widths[j]
        p = c.paragraphs[0]
        p.paragraph_format.space_before = Pt(1)
        p.paragraph_format.space_after = Pt(1)
        r = p.add_run(val)
        r.font.size = Pt(8.0)
        r.font.name = 'Calibri'

# 5. Budget & Invoice
add_heading('5. Budget Allocation & Official Documentation')
add_body('• Maximum Entitlement: RM 300.00 (~$67.00 USD) under Section 4.2 of the FYP Handbook.\n• Service Provider: Google Cloud / Google AI Studio (API Token Billing).\n• Supporting Deliverable: An itemized official Google Cloud Tax Invoice detailing transaction ID, student name, and token usage.')

# 6. Signatures (Student & Supervisor)
sig_table = doc.add_table(rows=1, cols=2)
sig_table.alignment = WD_TABLE_ALIGNMENT.CENTER
sig_cells = sig_table.rows[0].cells
sig_cells[0].width = Inches(3.6)
sig_cells[1].width = Inches(3.6)

# Left cell: Student signature
p_stu = sig_cells[0].paragraphs[0]
p_stu.paragraph_format.space_before = Pt(8)
p_stu.paragraph_format.space_after = Pt(0)
p_stu.paragraph_format.line_spacing = 1.15

r_stu_lbl = p_stu.add_run('Submitted by\n\n\n')
r_stu_lbl.bold = True
r_stu_lbl.font.size = Pt(9.0)
r_stu_lbl.font.name = 'Calibri'
r_stu_lbl.font.color.rgb = RGBColor(0x0F, 0x29, 0x42)

r_stu_line = p_stu.add_run('_________________________________________\n')
r_stu_line.font.size = Pt(8.5)
r_stu_line.font.name = 'Calibri'

r_stu_name = p_stu.add_run('Mahmoud Ashraf Mahmoud\n')
r_stu_name.bold = True
r_stu_name.font.size = Pt(9.0)
r_stu_name.font.name = 'Calibri'

r_stu_det = p_stu.add_run(
    'Student ID: 1002058863\n'
    'B.Eng (Hons) Computer Engineering (AI)\n'
    'Date: _________________________'
)
r_stu_det.font.size = Pt(8.5)
r_stu_det.font.name = 'Calibri'

# Right cell: Supported by Supervisor
p_sup = sig_cells[1].paragraphs[0]
p_sup.paragraph_format.space_before = Pt(8)
p_sup.paragraph_format.space_after = Pt(0)
p_sup.paragraph_format.line_spacing = 1.15

r_sup_lbl = p_sup.add_run('Supported by\n\n\n')
r_sup_lbl.bold = True
r_sup_lbl.font.size = Pt(9.0)
r_sup_lbl.font.name = 'Calibri'
r_sup_lbl.font.color.rgb = RGBColor(0x0F, 0x29, 0x42)

r_sup_line = p_sup.add_run('_________________________________________\n')
r_sup_line.font.size = Pt(8.5)
r_sup_line.font.name = 'Calibri'

r_sup_name = p_sup.add_run('Assoc. Prof. Ir. Ts. Dr. Chow Li Sze\n')
r_sup_name.bold = True
r_sup_name.font.size = Pt(9.0)
r_sup_name.font.name = 'Calibri'

r_sup_det = p_sup.add_run(
    'FYP supervisor\n'
    'Faculty of Engineering, Technology and Built Environment\n'
    'Date: _________________________'
)
r_sup_det.font.size = Pt(8.5)
r_sup_det.font.name = 'Calibri'

# Save DOCX
doc.save(str(DOCX_OUT))
print(f"Generated DOCX: {DOCX_OUT}")

# Convert to PDF via Word COM Automation
try:
    import win32com.client
    word = win32com.client.DispatchEx("Word.Application")
    word.Visible = False
    word.DisplayAlerts = 0
    try:
        wdoc = word.Documents.Open(str(DOCX_OUT.resolve()), ReadOnly=True)
        wdoc.SaveAs2(str(PDF_OUT.resolve()), FileFormat=17) # 17 = wdFormatPDF
        wdoc.Close(0)
        print(f"Successfully generated PDF: {PDF_OUT} ({PDF_OUT.stat().st_size:,} bytes)")
    finally:
        word.Quit()
except Exception as e:
    print(f"Word PDF export exception: {e}")
