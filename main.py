#!/usr/bin/env python3
"""RAKSHA — SECRET WARDS: Multilingual Privacy Firewall for Healthcare Records.

Track 3: Secret Wards CLI entry point.
Processes heterogeneous hospital exports offline, on CPU only, with zero external AI models.

Usage:
    python main.py --input <input_dir> --output <output_dir>
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Add project root to sys.path
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from backend.core.pipeline import RakshaPipeline


def load_policy(policy_path: Path) -> dict:
    """Load policy configuration from YAML without hard dependencies."""
    policy: dict = {}
    if not policy_path.exists():
        return policy
    for line in policy_path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" in line:
            k, v = (x.strip() for x in line.split(":", 1))
            if v.isdigit():
                policy[k] = int(v)
            elif v.lower() == "true":
                policy[k] = True
            elif v.lower() == "false":
                policy[k] = False
            else:
                policy[k] = v.strip('"').strip("'")
    return policy


def main() -> int:
    parser = argparse.ArgumentParser(
        description="RAKSHA: Multilingual Privacy Firewall for Healthcare Records"
    )
    parser.add_argument(
        "--input", required=True, help="Path to input hospital records directory"
    )
    parser.add_argument(
        "--output", required=True, help="Path to output directory for sanitized release"
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("RAKSHAK_POLICY", str(HERE / "config" / "policy.yaml")),
        help="Path to policy YAML configuration",
    )
    args = parser.parse_args()

    input_path = args.input.strip("'\"")
    output_path = args.output.strip("'\"")
    policy_str = args.policy.strip("'\"")

    policy = load_policy(Path(policy_str))
    pipeline = RakshaPipeline(policy=policy)
    pipeline.run(input_dir=input_path, output_dir=output_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
