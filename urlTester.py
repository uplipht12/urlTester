import csv
import http.client
import sys
from urllib.parse import urlparse
#from colorama import Fore, Style, init

############
# Quick script to do high-level recon over a list of domains.
# Aims to solve the problem of having a list of domains from scrapers or scanners and not knowing which ones are active or what their status is.
# Useful aid to rule out internal domains, dead domains, etc before doing more in-depth recon.
# Note: The output of this tool should not be relied on for complete accuracy, as some domains may repond differently based on various factors (e.g. rate limiting, geolocation, etc). Always verify results with additional tools and manual testing.
# Options to normalize input, output in HTML or CSV, and force HTTP scheme.
# Usage: python urlTester.py -i <input_file> [-d] [-o <output_file>] [-http] [-csv] [-html] [-t <timeout>]
# Example: python urlTester.py -i domains.txt -d -o results.txt -html -t 5
############



if("-h" in sys.argv or "-H" in sys.argv or len(sys.argv) < 2):
    print("Usage: python urlTester.py <input_file> [-d] [-o <output_file>] [-i <input_file>] [-t timeout(s)] [-http] [-csv] [-html]")
    print("Options:")
    print(" -i, -I   Output file name. By default, the output will be saved as <input_file>.out.txt. This file will not be changed or edited.")
    print(" -o, -O   Output file name. By default, the output will be saved as <input_file>.out.txt. If html or csv is specified, the output file will be named <input_file>.html or <input_file>.csv respectively.")
    print("  -d, -D   Domain-only mode. Input file should contain only domain names. The script will prepend 'https://' to each domain.")
    print(" -t, -T   Set timeout for HTTP requests (default is 3 seconds)")
    print(" -http    TODO: Add HTTP scheme for all URLs. By default, the script will use HTTPS")
    print (" -csv     Output results in CSV format.")
    print (" -html    Potentially dangerous (XSS if malicious reponse body or URLs): Output results in HTML format.")
    

    sys.exit(0)

if("-i" in sys.argv or "-I" in sys.argv):
    index = sys.argv.index("-i") if "-i" in sys.argv else sys.argv.index("-I")
    if index + 1 < len(sys.argv):
        list_filename = sys.argv[index + 1]
    else:
        print("Error: Input file name not provided after -i or -I.")
        sys.exit(1)
else:
    sys.exit("Error: Input file name is required. Please provide an input file using the -i or -I flag.")

if("-o" in sys.argv or "-O" in sys.argv):
    index = sys.argv.index("-o") if "-o" in sys.argv else sys.argv.index("-O")
    if index + 1 < len(sys.argv):
        dest = sys.argv[index + 1]
    else:
        dest = list_filename + '.out.txt'

if("-d" in sys.argv or "-D" in sys.argv):
    #domain only moode, need to edit lines to include http or https
    with open(list_filename, 'r', encoding='utf-8') as in_file:
        with open(list_filename + "_normalized.txt", 'w', encoding='utf-8') as out_file:
            for line_number, line in enumerate(in_file, start=1):
                tmp = list()
                url = line.strip()
                if not url:
                    continue
                else:
                    if url[0:4] != "http":
                        url = "https://" + url
                tmp.append(url)
                for url in tmp:
                    out_file.write(f"{url}\n")
            list_filename = list_filename + "_normalized.txt"

if("-html" in sys.argv or "-HTML" in sys.argv):
    makehtml = True

if("-csv" in sys.argv or "-CSV" in sys.argv):
    makecsv = True

if("-http" in sys.argv or "-HTTP" in sys.argv):
    print("TODO: Force HTTP scheme for all URLs. By default, the script will use the scheme specified in the input URLs or default to HTTPS if not specified.")
    print("Please rerun without the HTTP flag for now.")
    sys.exit(0)

if("-t" in sys.argv or "-T" in sys.argv):
    index = sys.argv.index("-t") if "-t" in sys.argv else sys.argv.index("-T")
    if index + 1 < len(sys.argv):
        try:
            custtimeout = int(sys.argv[index + 1])
        except ValueError:
            print("Error: Invalid timeout value provided after -t. Please provide an integer value for the timeout in seconds.")
            sys.exit(1)
    else:
        print("Error: Timeout value not provided after -t.")
        sys.exit(1)
else:
    custtimeout = 3

print(f"Reading URLs from: {list_filename}")
with open(list_filename, 'r', encoding='utf-8') as in_file, open(dest, 'w', encoding='utf-8') as out_file:
    for line_number, line in enumerate(in_file, start=1):
        url = line.strip()
        if not url:
            continue
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(host, port=port, timeout=custtimeout)
            else:
                conn = http.client.HTTPConnection(host, port=port, timeout=custtimeout)

            conn.request("GET", path)
            response = conn.getresponse()
            print(f"URL: {url} - Status: {response.status} - Reason: {response.reason}")
            if (conn):
                out_file.write(f"URL: {url} \nStatus: {response.status} \nReason: {response.reason}\n")
                out_file.write("-" * 40 + "\n")
            if response.status == 200:
                print(f"URL: {url} is accessible.")
                out_file.write(f"URL: {url} is accessible.\n")
            conn.close()
        except Exception as e:
            print(f"URL: {url} - Error: {e}")
            #out_file.write(f"URL: {url} - Error: {e}\n")

if (makecsv):
    csv_dest = dest.rsplit('.', 1)[0] + '.csv' if '.' in dest else dest + '.csv'
    with open(dest, 'r', encoding='utf-8') as in_file:
        lines = in_file.readlines()

    entries = []
    current = {}
    for line in lines:
        line = line.strip()
        if line.startswith("URL: ") and "Status:" not in line:
            if "is accessible" in line:
                if current:
                    current["accessible"] = True
            continue
        if line.startswith("URL: "):
            if current:
                entries.append(current)
            current = {"url": "", "status": "", "reason": "", "accessible": False}
            current["url"] = line.split("URL: ", 1)[1].strip()
        elif line.startswith("Status: "):
            current["status"] = line.split("Status: ", 1)[1].strip()
        elif line.startswith("Reason: "):
            current["reason"] = line.split("Reason: ", 1)[1].strip()
        elif line.startswith("-" * 10):
            continue
    if current:
        entries.append(current)

    with open(csv_dest, 'w', encoding='utf-8', newline='') as cf:
        writer = csv.writer(cf)
        writer.writerow(["#", "URL", "Status", "Reason", "Accessible"])
        for i, entry in enumerate(entries, start=1):
            accessible_text = "Yes" if entry["accessible"] else "No"
            writer.writerow([i, entry["url"], entry["status"], entry["reason"], accessible_text])

    print(f"CSV report saved to: {csv_dest}")


if (makehtml):
    html_dest = dest.rsplit('.', 1)[0] + '.html' if '.' in dest else dest + '.html'
    with open(dest, 'r', encoding='utf-8') as in_file:
        lines = in_file.readlines()

    entries = []
    current = {}
    for line in lines:
        line = line.strip()
        if line.startswith("URL: ") and "Status:" not in line:
            if "is accessible" in line:
                if current:
                    current["accessible"] = True
            continue
        if line.startswith("URL: "):
            if current:
                entries.append(current)
            current = {"url": "", "status": "", "reason": "", "accessible": False}
            current["url"] = line.split("URL: ", 1)[1].strip()
        elif line.startswith("Status: "):
            current["status"] = line.split("Status: ", 1)[1].strip()
        elif line.startswith("Reason: "):
            current["reason"] = line.split("Reason: ", 1)[1].strip()
        elif line.startswith("-" * 10):
            continue
    if current:
        entries.append(current)

    with open(html_dest, 'w', encoding='utf-8') as hf:
        hf.write("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n")
        hf.write("<title>URL Test Results</title>\n")
        hf.write("<style>\n")
        hf.write("  body { font-family: Arial, sans-serif; margin: 20px; background: #1e1e1e; color: #d4d4d4; }\n")
        hf.write("  h1 { color: #569cd6; }\n")
        hf.write("  table { border-collapse: collapse; width: 100%; margin-top: 20px; }\n")
        hf.write("  th, td { border: 1px solid #444; padding: 8px 12px; text-align: left; }\n")
        hf.write("  th { background: #264f78; color: #fff; }\n")
        hf.write("  tr:nth-child(even) { background: #2d2d2d; }\n")
        hf.write("  tr:nth-child(odd) { background: #252525; }\n")
        hf.write("  .ok { color: #4ec9b0; }\n")
        hf.write("  .err { color: #f44747; }\n")
        hf.write("  a { color: #569cd6; }\n")
        hf.write("</style>\n</head>\n<body>\n")
        hf.write(f"<h1>URL Test Results</h1>\n")
        hf.write(f"<p>Total URLs tested: {len(entries)}</p>\n")
        hf.write("<table>\n<tr><th>#</th><th>URL</th><th>Status</th><th>Reason</th><th>Accessible</th></tr>\n")
        for i, entry in enumerate(entries, start=1):
            css = "ok" if entry["accessible"] else "err"
            accessible_text = "Yes" if entry["accessible"] else "No"
            hf.write(f'<tr><td>{i}</td><td><a href="{entry["url"]}">{entry["url"]}</a></td>')
            hf.write(f'<td class="{css}">{entry["status"]}</td>')
            hf.write(f'<td>{entry["reason"]}</td>')
            hf.write(f'<td class="{css}">{accessible_text}</td></tr>\n')
        hf.write("</table>\n</body>\n</html>\n")

    print(f"HTML report saved to: {html_dest}")


sys.exit(0)