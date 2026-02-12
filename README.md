Quick script to do high-level recon over a list of domains.

Aims to solve the problem of having a list of domains from scrapers or scanners and not knowing which ones are active or what their status is.
Useful aid to rule out internal domains, dead domains, etc before doing more in-depth recon.

Note: The output of this tool should not be relied on for complete accuracy, as some domains may repond differently based on various factors (e.g. rate limiting, geolocation, etc). Always verify results with additional tools and manual testing.

Options to normalize input, output in HTML or CSV, and force HTTP scheme.

Usage: python urlTester.py -i <input_file> [-d] [-o <output_file>] [-http(not working currently)] [-csv] [-html] [-t <timeout>]


Example: python urlTester.py -i domains.txt -d -o results.txt -html -t 5