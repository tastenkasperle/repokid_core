"""Model Context Protocol (MCP) server for Repokid Core."""

import json
import sys
from typing import Any, Dict
from src.core.analyzer import PolicyAnalyzer
from src.core.engine import RepokidEngine
from src.core.vault import RollbackVault

vault = RollbackVault()
engine = RepokidEngine(vault=vault)


def handle_request(req: Dict[str, Any]) -> Dict[str, Any]:
    method = req.get("method")
    params = req.get("params", {})
    req_id = req.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "repokid-mcp", "version": "1.0.0"}
            }
        }

    elif method in ("notifications/initialized", "initialized") or (isinstance(method, str) and method.startswith("notifications/")) or req_id is None:
        return None

    elif method == "ping":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }

    elif method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "repokid_audit_policy",
                        "description": "Audits an AWS IAM policy JSON against observed action usage to detect over-privilege.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "policy": {"type": "object", "description": "The IAM policy document"},
                                "used_actions": {"type": "array", "items": {"type": "string"}, "description": "List of actual used actions"}
                            },
                            "required": ["policy", "used_actions"]
                        }
                    },
                    {
                        "name": "repokid_repo_policy",
                        "description": "Prunes unused permissions from an IAM policy and stores a rollback snapshot in the vault.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "role_arn": {"type": "string", "description": "AWS Role ARN"},
                                "policy": {"type": "object", "description": "The IAM policy document"},
                                "used_actions": {"type": "array", "items": {"type": "string"}, "description": "List of actual used actions"},
                                "protected_actions": {"type": "array", "items": {"type": "string"}, "description": "Actions to preserve regardless of usage"}
                            },
                            "required": ["role_arn", "policy", "used_actions"]
                        }
                    },
                    {
                        "name": "repokid_rollback",
                        "description": "Restores a previous policy snapshot from the rollback vault.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "role_arn": {"type": "string", "description": "AWS Role ARN"},
                                "target_revision": {"type": "integer", "description": "Optional specific revision number"}
                            },
                            "required": ["role_arn"]
                        }
                    }
                ]
            }
        }

    elif method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments", {})

        try:
            if tool_name == "repokid_audit_policy":
                result = PolicyAnalyzer.audit_least_privilege(args["policy"], args["used_actions"])
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]}
                }

            elif tool_name == "repokid_repo_policy":
                result = engine.repo_policy(
                    role_arn=args["role_arn"],
                    policy=args["policy"],
                    used_actions=args["used_actions"],
                    protected_actions=args.get("protected_actions")
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]}
                }

            elif tool_name == "repokid_rollback":
                result = engine.rollback(
                    role_arn=args["role_arn"],
                    target_revision=args.get("target_revision")
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]}
                }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"}
                }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(e)}
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": "Method not found"}
    }


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            req = json.loads(line)
            res = handle_request(req)
            if res is not None:
                sys.stdout.write(json.dumps(res) + "\n")
                sys.stdout.flush()
        except Exception as e:
            err_res = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}
            sys.stdout.write(json.dumps(err_res) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
