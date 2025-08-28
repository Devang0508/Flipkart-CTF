import csv
import re
import sys
import json

# -----------------------------
# Define regex patterns for PII
# -----------------------------
patterns = {
    # A. Standalone PII (always considered PII)
    "phone": re.compile(r"\b\d{10}\b"),                          # 10 digit phone number
    "aadhar": re.compile(r"\b\d{12}\b"),                         # 12 digit Aadhaar
    "passport": re.compile(r"\b[A-PR-WYa-pr-wy][1-9]\d{5,7}\b"), # Passport number
    "upi_id": re.compile(r"\b[\w\.-]+@[\w\.-]+\b"),              # UPI id (user@bank)

    # B. Combinatorial PII (PII only when >=2 appear together)
    "email": re.compile(r"[^@]+@[^@]+\.[^@]+"),                  # email address
    "ip_address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),    # IPv4
    "name": re.compile(r"[A-Z][a-z]+(?: [A-Z][a-z]+)+"),         # Full name (first + last)
    "address": re.compile(r".*\d{6}.*"),                         # Address containing PIN code
    # Non-PII standalone (avoid false positives) like city/pincode not included here
}

# -----------------------------
# Redaction rules
# -----------------------------
def redact_value(key, value):
    if key == "phone":
        return value[:2] + "XXXXXX" + value[-2:]
    elif key == "aadhar":
        return "XXXX-XXXX-" + value[-4:]
    elif key == "email":
        return value[:2] + "XXX@" + value.split("@")[-1]
    elif key == "ip_address":
        return "XXX.XXX.XXX." + value.split(".")[-1]
    elif key == "upi_id":
        return value[:2] + "XXX@" + value.split("@")[-1]
    elif key == "passport":
        return "PXXXXXXX"
    elif key == "name":
        parts = value.split()
        return " ".join([p[0] + "XXX" for p in parts])
    elif key == "address":
        return "REDACTED_ADDRESS"
    return value  # default return if not matched


# Extract key-value pairs from JSON-like field
def extract_key_values(data: str) -> dict:
    if not data:
        return {}
    s = data.strip().strip('"').strip("'")
    pattern = re.compile(r'"?([A-Za-z0-9_]+)"?\s*:\s*"?([^,"}]+)"?')
    extracted = {}
    for match in pattern.finditer(s):
        key, value = match.groups()
        extracted[key] = value.strip()
    return extracted


# Main processing
def process_file(input_file):
    output_file = "redacted_output_Devang_Pratap_Singh_Yadav.csv"

    with open(input_file, "r", encoding="utf-8") as infile, \
         open(output_file, "w", newline="", encoding="utf-8") as outfile:

        reader = csv.DictReader(infile)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            raw_data = row.get("data_json", "")
            data = extract_key_values(raw_data)

            is_pii = False
            redacted_data = {}
            found_combinatorial = []  # track combinatorial PII matches

            for key, value in data.items():
                if not isinstance(value, str):
                    redacted_data[key] = value
                    continue

                # Check standalone PII
                if key in ["phone", "aadhar", "passport", "upi_id"] and patterns[key].search(value):
                    redacted_data[key] = redact_value(key, value)
                    is_pii = True

                # Check combinatorial PII
                elif key in ["email", "ip_address", "name", "address"] and patterns[key].search(value):
                    found_combinatorial.append((key, value))
                    redacted_data[key] = value  # redact later if needed

                else:
                    redacted_data[key] = value

            # If ≥2 combinatorial PII exist → mark as PII
            if len(found_combinatorial) >= 2:
                is_pii = True
                for key, value in found_combinatorial:
                    redacted_data[key] = redact_value(key, value)

            writer.writerow({
                "record_id": row["record_id"],
                "redacted_data_json": json.dumps(redacted_data),
                "is_pii": str(is_pii)
            })

    print(f"[+] Output saved to {output_file}")

# Run program
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python detector_Devang_Pratap_Singh_Yadav.py iiscp_pii_dataset.csv")
    else:
        process_file(sys.argv[1])
