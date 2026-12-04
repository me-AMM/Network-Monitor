"""Spreadsheet-safe CSV cells (security task NM-SEC-03): a cell that starts with = + - @ TAB or CR
would run as a formula in Excel, LibreOffice or Google Sheets, so it gets a leading apostrophe."""
import csv

# OWASP CSV Injection: cells must not start with these characters
DANGEROUS_FIRST_CHARS = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value):
    """Make one cell safe to open in Excel / LibreOffice / Google Sheets."""
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return value  # real numbers stay numbers
    text = str(value)
    # also escape a leading apostrophe, so csv_unsafe() can always undo this exactly
    if text.startswith(DANGEROUS_FIRST_CHARS) or text.startswith("'"):
        return "'" + text
    return text


def csv_unsafe(text):
    """Undo csv_safe() when the app reads its own files back for display."""
    if isinstance(text, str) and len(text) > 1 and text[0] == "'" and text[1] in "=+-@\t\r'":
        return text[1:]
    return text


def write_rows(path, header, rows):
    """The ONLY way the app should write a CSV file."""
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, quoting=csv.QUOTE_MINIMAL)
        w.writerow([csv_safe(h) for h in header])
        for row in rows:
            w.writerow([csv_safe(v) for v in row])


def find_formula_cells(rows):
    """For Upload rules: return (row, column) of every cell that starts like a formula."""
    bad = []
    for r, row in enumerate(rows, start=2):  # row 1 is the header
        for c, value in enumerate(row, start=1):
            if isinstance(value, str) and value.startswith(DANGEROUS_FIRST_CHARS):
                bad.append((r, c))
    return bad
