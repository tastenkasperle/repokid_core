"""Command Line Interface for Repokid Core."""

import argparse
import json
import sys
from pathlib import Path
from src.core.analyzer import PolicyAnalyzer
from src.core.engine import RepokidEngine
from src.core.vault import RollbackVault


def load_json(path_str: str) -> dict:
    path = Path(path_str)
    if not path.is_file():
        print(f"Error: File not found: {path_str}", file=sys.stderr)
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="repokid",
        description="Repokid Core - AWS IAM Least-Privilege Pruner & SQLite Rollback Vault"
    )
    parser.add_argument("--db", default="repokid_vault.db", help="Path to SQLite rollback vault")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: audit
    audit_parser = subparsers.add_parser("audit", help="Audit an IAM policy against observed usage")
    audit_parser.add_argument("--policy", required=True, help="Path to IAM policy JSON")
    audit_parser.add_argument("--used", required=True, help="Path to used actions JSON array")

    # Subcommand: repo
    repo_parser = subparsers.add_parser("repo", help="Prune unused actions and store snapshot in vault")
    repo_parser.add_argument("--role-arn", required=True, help="Target AWS Role ARN")
    repo_parser.add_argument("--policy", required=True, help="Path to IAM policy JSON")
    repo_parser.add_argument("--used", required=True, help="Path to used actions JSON array")
    repo_parser.add_argument("--protect", nargs="*", default=[], help="Actions or prefixes to protect from removal")
    repo_parser.add_argument("--out", help="Optional output path for hardened policy JSON")

    # Subcommand: history
    hist_parser = subparsers.add_parser("history", help="View revision history for a role")
    hist_parser.add_argument("--role-arn", required=True, help="Target AWS Role ARN")

    # Subcommand: rollback
    rb_parser = subparsers.add_parser("rollback", help="Roll back role policy to previous snapshot")
    rb_parser.add_argument("--role-arn", required=True, help="Target AWS Role ARN")
    rb_parser.add_argument("--rev", type=int, help="Optional specific revision number to restore")

    args = parser.parse_args()
    vault = RollbackVault(db_path=args.db)
    engine = RepokidEngine(vault=vault)

    if args.command == "audit":
        policy_data = load_json(args.policy)
        used_actions = load_json(args.used)
        result = PolicyAnalyzer.audit_least_privilege(policy_data, used_actions)
        print(json.dumps(result, indent=2))

    elif args.command == "repo":
        policy_data = load_json(args.policy)
        used_actions = load_json(args.used)
        result = engine.repo_policy(
            role_arn=args.role_arn,
            policy=policy_data,
            used_actions=used_actions,
            protected_actions=args.protect
        )
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(result["hardened_policy"], f, indent=2)
            print(f"Hardened policy written to {args.out}")
        print(json.dumps(result, indent=2))

    elif args.command == "history":
        history = vault.get_history(args.role_arn)
        print(json.dumps(history, indent=2))

    elif args.command == "rollback":
        result = engine.rollback(role_arn=args.role_arn, target_revision=args.rev)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
