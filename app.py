import streamlit as tf
import re
import docx
import openpyxl
import io

# --- CONFIGURATION & PAGE SETUP ---
tf.set_page_config(
    page_title="Free Privacy & DLP File Inspector",
    page_icon="🛡️",
    layout="centered"
)

# --- PII & COMPLIANCE REGEX PATTERNS ---
# These patterns mimic enterprise DLP basic inspection rules
PATTERNS = {
    "Social Security Number (SSN)": r'\b\d{3}-\d{2}-\d{4}\b',
    "National Identity Card (NIC)": r'\b\d{5}-\d{7}-\d{1}\b|\b\d{9,12}\b', # Generic & common formats
    "Credit Card Number": r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
    "Email Address": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
    "Employee Salary/Financial Info": r'(?i)\b(salary|wages|compensation|payroll|bonus|income)\b[\s\S]{0,25}\b(\d+[\d,.]*)\b',
    "HIPAA/Medical Data Indicator": r'(?i)\b(medical record|diagnosis|patient|prescription|treatment|billing code|health insurance|mrn)\b'
}

# --- FILE EXTRACTORS ---
def extract_text_from_txt(file_bytes):
    return file_bytes.decode("utf-8", errors="ignore")

def extract_text_from_docx(file_bytes):
    doc = docx.Document(io.BytesIO(file_bytes))
    full_text = []
    for para in doc.paragraphs:
        full_text.append(para.text)
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                full_text.append(cell.text)
    return "\n".join(full_text)

def extract_text_from_xlsx(file_bytes):
    wb = openpyxl.load_workbook(io.BytesIO(file_bytes), data_only=True)
    text_content = []
    for sheet in wb.worksheets:
        for row in sheet.iter_rows(values_only=True):
            row_text = [str(cell) for cell in row if cell is not None]
            if row_text:
                text_content.append(" ".join(row_text))
    return "\n".join(text_content)

# --- APP INTERFACE ---
tf.title("🛡️ AI-Powered Data Loss Prevention (DLP) Scanner")
tf.markdown("""
Ensure your files comply with **GDPR, HIPAA, and corporate privacy policies** before sharing them. 
This tool inspects document contents locally for sensitive PII, financial metrics, or medical records.
""")
tf.info("🔒 **Privacy Note:** Your files are processed in-memory and are never saved or uploaded to an external server.")

tf.divider()

# File Uploader component supporting multiple extensions
uploaded_file = tf.file_uploader(
    "Choose a file to inspect", 
    type=["txt", "docx", "xlsx", "xls"]
)

if uploaded_file is not None:
    file_name = uploaded_file.name
    file_bytes = uploaded_file.read()
    
    with tf.spinner("Analyzing document structure and scanning elements..."):
        try:
            # Route file to its respective reader
            if file_name.endswith('.txt'):
                file_text = extract_text_from_txt(file_bytes)
            elif file_name.endswith('.docx'):
                file_text = extract_text_from_docx(file_bytes)
            elif file_name.endswith('.xlsx') or file_name.endswith('.xls'):
                file_text = extract_text_from_xlsx(file_bytes)
            else:
                file_text = ""
                tf.error("Unsupported file format.")
            
            # Analyze text against predefined compliance patterns
            findings = {}
            for label, pattern in PATTERNS.items():
                matches = re.findall(pattern, file_text)
                if matches:
                    findings[label] = len(matches)
            
            # --- PRESENT RESULTS ---
            tf.subheader("Inspection Analysis")
            
            if findings:
                tf.error(f"🛑 **Status: CONFIDENTIAL DATA DETECTED**")
                tf.markdown(
                    f"The file `{file_name}` contains sensitive patterns violating privacy baselines (GDPR/HIPAA)."
                )
                
                # Render results in a clean table format
                tf.markdown("### 📋 Detected Violations Breakdown")
                data_rows = [{"Sensitive Data Type": k, "Occurrences Found": v} for k, v in findings.items()]
                tf.table(data_rows)
                
                # Contextual Warning based on finding types
                if any("HIPAA" in k for k in findings):
                    tf.warning("⚠️ **HIPAA Warning:** Medical terms or record identifiers discovered. Do not distribute publicly.")
                if any("SSN" in k or "NIC" in k for k in findings):
                    tf.warning("⚠️ **Identity Risk:** Unique identification keys detected. High risk of identity spoofing if leaked.")
                    
            else:
                tf.success(f"✅ **Status: SIMPLE / CLEAR**")
                tf.markdown(f"No explicitly sensitive PII, financial thresholds, or HIPAA/GDPR data anchors were caught in `{file_name}`.")
                
        except Exception as e:
            tf.error(f"An error occurred while reading the file structure: {e}")

tf.divider()
tf.caption("Developed for cybersecurity awareness & compliance evaluation.")
