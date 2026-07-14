# CVE KB Extractor

A Python script to extract CVE IDs from Microsoft Knowledge Base (KB) articles using the Vulners API.

## Features

- Takes KB identifiers from command line arguments or a file
- Queries the Vulners API for each KB
- Extracts and lists associated CVE IDs
- Outputs results as JSON to `cve_results.json`
- Handles errors gracefully (network issues, missing API key, invalid KB)
- Provides a summary of results

## Requirements

- Python 3.x
- `requests` library
- Vulners API key (set as environment variable `VULNERS_API_KEY`)

## Installation

1. Clone or download this repository
2. Install the required Python package:
   ```bash
   pip install requests
   ```

## Usage

### Set your Vulners API key

```bash
export VULNERS_API_KEY="your_vulners_api_key_here"
```

### Extract CVEs from KB IDs

#### From command line arguments:
```bash
python extract_cves.py KB4493470 KB4503308
```

#### From a file (one KB per line):
```bash
python extract_cves.py -f kb_list.txt
```

#### Mixed usage:
```bash
python extract_cves.py KB4493470 -f additional_kbs.txt
```

### Output

Results are saved to `cve_results.json` in the following format:
```json
{
  "KB4493470": ["CVE-2019-0708", "CVE-2019-1105"],
  "KB4503308": ["CVE-2019-1106"]
}
```

A summary is also printed to the console showing:
- Total KBs processed
- Total CVEs found
- Location of the results file

## Error Handling

The script handles various error conditions:
- Missing `VULNERS_API_KEY` environment variable
- File not found when using `-f/--file`
- Network issues or API unavailable
- Invalid KB identifiers
- Unexpected API responses

In case of errors for a specific KB, the script will continue processing other KBs and report the error.

## Example

```bash
export VULNERS_API_KEY="your_api_key"
python extract_cves.py KB4493470 KB4503308
```

Output:
```
Processing KB4493470...
  Found 2 CVE(s): CVE-2019-0708, CVE-2019-1105
Processing KB4503308...
  Found 1 CVE(s): CVE-2019-1106

Results saved to 'cve_results.json'

=== Summary ===
Total KBs processed: 2
Total unique CVEs found: 3
Results saved to: cve_results.json
```

## Notes

- The script respects rate limits by processing requests sequentially
- CVEs are reported as they appear in the Vulners database
- Empty CVE lists indicate either no associated CVEs or an error during processing

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.