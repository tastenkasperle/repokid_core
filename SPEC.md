# SPECIFICATION: Repokid Core (Least-Privilege IAM Engine & Rollback Vault)

## 1. Problemstellung & Herkunft
- **Original:** `Netflix/repokid` (Enterprise Least-Privilege Daemon).
- **Bottlenecks des Originals:** Schwerfällige AWS Aardvark & DynamoDB Infrastruktur erforderlich, keine Offline-Fähigkeit, kein einfacher Standalone-Rollback.
- **Veredelung:**
  - Zero-Infra Standalone Engine in Python 3.
  - Parsing von AWS IAM Policies (Statements, Actions, Wildcards like `s3:*`, `dynamodb:Get*`).
  - Gegenüberstellung gegen reale Access Advisor / CloudTrail Usage-Listen.
  - Automatisches "Repoing" (Entfernen nicht genutzter Services/Actions aus Allow-Statements).
  - Lokaler SQLite-Rollback-Tresor: Versionierung jeder Policy-Mutation mit SHA-256 Checksumme und 1-Click Rollback.
  - Headless MCP-Server für DevSecOps- und Security-Agenten.

## 2. Anti-Carbonara Architektur
- `src/core/vault.py`: SQLite Policy- und Revisions-Tresor (Rollbacks, Audit-Log, Hash-Verifikation).
- `src/core/analyzer.py`: Policy-Parser, Action-Expansion und Gap-Analyse (Erlaubt vs. Genutzt).
- `src/core/engine.py`: Least-Privilege Policy-Synthesizer (Strippen ungenutzter Rechte, Bewahren von Deny/Wildcards nach Whitelist).
- `src/cli/main.py`: Standalone CLI (`audit`, `repo`, `rollback`, `history`).
- `src/mcp/server.py`: Model Context Protocol Stdio-Server.
