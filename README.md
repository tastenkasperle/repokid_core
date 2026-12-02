# 🔐 Repokid Core — Zero-Infra Least-Privilege IAM Engine & Rollback Vault

[![PyPI version](https://img.shields.io/pypi/v/repokid-core.svg?color=blue)](https://pypi.org/project/repokid-core/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Pure%20Python)-brightgreen.svg)]()
[![MCP Compatible](https://img.shields.io/badge/MCP-Stdio%20Server-purple.svg)](server.json)
[![Raptor Guard Certified](https://img.shields.io/badge/SAST%20Audit-0%20Vulnerabilities-success.svg)]()

> **Netflix's Repokid Least-Privilege IAM algorithm — completely decoupled from DynamoDB & Aardvark, with a cryptographic SHA-256 SQLite Rollback Vault and native MCP support.**

```bash
pip install repokid-core
```

---

## 🎯 Why Repokid Core?

The original `Netflix/repokid` pioneered automated AWS IAM least-privilege enforcement, but required heavy infrastructure (AWS Aardvark, DynamoDB, Redis) and lacked offline capability or a simple local rollback mechanism.

**Repokid Core** distills the core algorithm into a **zero-dependency Python 3 engine** with:
- **Zero Infrastructure:** Runs 100% locally/offline against any AWS IAM Policy JSON and Access Advisor / CloudTrail usage list.
- **Smart Wildcard & Deny Preservation:** Strips unused `Allow` actions while strictly preserving `Deny` statements and protected action whitelists.
- **Cryptographic Rollback Vault:** Every policy mutation is versioned in a local SQLite vault with **SHA-256 integrity checksums** and 1-command instant rollback.
- **Native MCP Server:** Ready for autonomous DevSecOps and Cloud Security agents (`repokid-mcp`).

---

## ⚡ Quickstart

### 1. CLI Usage

```bash
# Audit an IAM policy against observed usage
repokid-core audit --policy policy.json --used s3:GetObject ec2:DescribeInstances

# Prune unused permissions and store a cryptographic snapshot in the SQLite vault
repokid-core repo --role arn:aws:iam::123456789012:role/AppRole --policy policy.json --used s3:GetObject

# Inspect revision history
repokid-core history --role arn:aws:iam::123456789012:role/AppRole

# Instant 1-command rollback to a previous revision
repokid-core rollback --role arn:aws:iam::123456789012:role/AppRole
```

### 2. Model Context Protocol (MCP) Server

Add to your MCP client configuration (Claude Desktop, Antigravity, Cursor, etc.):

```json
{
  "mcpServers": {
    "repokid-core": {
      "command": "repokid-mcp"
    }
  }
}
```

#### Available MCP Tools
| Tool | Description |
| :--- | :--- |
| `repokid_audit_policy` | Audits an AWS IAM policy JSON against observed action usage to detect over-privilege. |
| `repokid_repo_policy` | Prunes unused permissions from an IAM policy and stores a SHA-256 rollback snapshot in SQLite. |
| `repokid_rollback` | Restores a previous policy snapshot from the local rollback vault. |

---

## 🏗️ Architecture

- `src/core/analyzer.py` — IAM Policy parser, action expansion & least-privilege gap analysis.
- `src/core/engine.py` — Least-privilege policy synthesizer (pruning unused actions, preserving `Deny` & protected whitelists).
- `src/core/vault.py` — Local SQLite revision vault with SHA-256 hash verification & instant rollback.
- `src/cli/main.py` — Standalone CLI (`audit`, `repo`, `rollback`, `history`).
- `src/mcp/server.py` — JSON-RPC 2.0 Stdio MCP server (`repokid-mcp`).

---

## 🧪 Verification & Security

```bash
python -m unittest discover -s tests -v
```

- **5/5 Unit & MCP Handshake Tests Passing**
- **0 External Dependencies** (Pure Python Standard Library)
- **Raptor Guard SAST Certified** (0 vulnerabilities)

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
