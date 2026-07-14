#!/usr/bin/env python3
"""
Extract CVE IDs from Microsoft Knowledge Base (KB) articles using the Vulners API.

Usage:
    python extract_cves.py KB1 KB2 KB3
    python extract_cves.py -f kb_list.txt
    python extract_cves.py --help

Environment:
    VULNERS_API_KEY: Your Vulners API key (required)
"""

import sys
import json
import os
import argparse
import requests
from typing import List, Dict, Optional


def fetch_cves_for_kb(kb_id: str, api_key: str) -> List[str]:
    """
    Query Vulners API for a given KB ID and extract CVE list.

    Args:
        kb_id: Microsoft KB identifier (e.g., 'KB4493470')
        api_key: Vulners API key

    Returns:
        List of CVE IDs (e.g., ['CVE-2019-0708', ...]). 
        Returns an empty list on errors or when no CVEs are found.
    """
    url = "https://vulners.com/api/v3/search/id/"
    headers = {
        "X-Api-Key": api_key,
        "Content-Type": "application/json"
    }
    payload = {
        "id": kb_id,
        "fields": ["cvelist", "title", "description"]
    }

    try:
        response = requests.post(url, json=payload, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()

        if data.get("result") != "OK":
            print(f"Warning: Vulners API returned non-OK result for {kb_id}: {data}")
            return []

        # Extract CVE list from the response
        documents = data.get("data", {}).get("documents", {})
        kb_data = documents.get(kb_id, {})
        cvelist = kb_data.get("cvelist", [])
        if not isinstance(cvelist, list):
            print(f"Warning: Unexpected cvelist format for {kb_id}: {cvelist}")
            return []

        return cvelist

    except requests.exceptions.RequestException as e:
        print(f"Error fetching data for {kb_id}: {e}")
        return []
    except json.JSONDecodeError as e:
        print(f"Error parsing JSON response for {kb_id}: {e}")
        return []


def main():
    parser = argparse.ArgumentParser(
        description="Extract CVE IDs from Microsoft KB articles using Vulners API."
    )
    parser.add_argument(
        "kb_ids",
        nargs="*",
        help="Microsoft KB identifiers (e.g., KB4493470)."
    )
    parser.add_argument(
        "-f", "--file",
        dest="kb_file",
        help="File containing KB identifiers (one per line)."
    )
    args = parser.parse_args()

    # Collect KB IDs from arguments and/or file
    kb_list: List[str] = []
    if args.kb_ids:
        kb_list.extend(args.kb_ids)
    if args.kb_file:
        try:
            with open(args.kb_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        kb_list.append(line)
        except FileNotFoundError:
            print(f"Error: File '{args.kb_file}' not found.")
            sys.exit(1)
        except Exception as e:
            print(f"Error reading file '{args.kb_file}': {e}")
            sys.exit(1)

    if not kb_list:
        print("Error: No KB identifiers provided. Use arguments or --file.")
        parser.print_help()
        sys.exit(1)

    # Get API key from environment
    api_key = os.environ.get("VULNERS_API_KEY")
    if not api_key:
        print("Error: VULNERS_API_KEY environment variable not set.")
        sys.exit(1)

    # Process each KB
    results: Dict[str, List[str]] = {}
    total_cves = 0
    for kb in kb_list:
        print(f"Processing {kb}...")
        cves = fetch_cves_for_kb(kb, api_key)
        results[kb] = cves
        total_cves += len(cves)
        if cves:
            print(f"  Found {len(cves)} CVE(s): {', '.join(cves)}")
        else:
            print(f"  No CVEs found or error occurred.")

    # Write results to JSON file
    output_file = "cve_results.json"
    try:
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\nResults saved to '{output_file}'")
    except Exception as e:
        print(f"Error writing to '{output_file}': {e}")
        sys.exit(1)

    # Print summary
    print("\n=== Summary ===")
    print(f"Total KBs processed: {len(kb_list)}")
    print(f"Total CVEs found (across all KBs): {total_cves}")
    # Calculate unique CVEs across all KBs
    unique_cves = set()
    for cve_list in results.values():
        unique_cves.update(cve_list)
    print(f"Total unique CVEs found: {len(unique_cves)}")
    print(f"Results saved to: {output_file}")


if __name__ == "__main__":
    main()