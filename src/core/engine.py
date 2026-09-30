"""Least-privilege policy synthesizer and repoing engine."""

import copy
from typing import Any, Dict, List, Optional, Set
from src.core.analyzer import PolicyAnalyzer
from src.core.vault import RollbackVault


class RepokidEngine:
    """Core synthesis engine that prunes unused permissions and generates safe least-privilege policies."""

    def __init__(self, vault: Optional[RollbackVault] = None) -> None:
        self.vault = vault or RollbackVault()

    def repo_policy(
        self,
        role_arn: str,
        policy: Dict[str, Any],
        used_actions: List[str],
        protected_actions: Optional[List[str]] = None,
        notes: str = "Automated repokid least-privilege run"
    ) -> Dict[str, Any]:
        """Prunes unused actions from policy, backs up original, and returns the hardened policy."""
        protected_set = {p.strip().lower() for p in (protected_actions or [])}
        normalized_used = {u.strip().lower() for u in used_actions}

        audit_result = PolicyAnalyzer.audit_least_privilege(policy, used_actions)
        unused_to_remove = set()

        for unused in audit_result["unused_actions"]:
            if unused not in protected_set:
                unused_to_remove.add(unused)

        # 1. Snapshot original policy in vault before modifying
        rev_before = self.vault.store_revision(
            role_arn=role_arn,
            policy_data=policy,
            removed_actions=[],
            notes=f"Snapshot before pruning: {notes}"
        )

        # 2. Build synthesized policy
        new_policy = copy.deepcopy(policy)
        new_statements = []

        statements = new_policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for stmt in statements:
            effect = stmt.get("Effect", "")
            if effect != "Allow":
                # Preserve all Deny statements intact
                new_statements.append(stmt)
                continue

            raw_actions = PolicyAnalyzer.normalize_actions(stmt.get("Action", []))
            surviving_actions = []

            for act in raw_actions:
                if act in unused_to_remove:
                    continue
                surviving_actions.append(act)

            if surviving_actions:
                new_stmt = copy.deepcopy(stmt)
                new_stmt["Action"] = surviving_actions if len(surviving_actions) > 1 else surviving_actions[0]
                new_statements.append(new_stmt)

        new_policy["Statement"] = new_statements

        # 3. Snapshot hardened policy in vault
        rev_after = self.vault.store_revision(
            role_arn=role_arn,
            policy_data=new_policy,
            removed_actions=sorted(list(unused_to_remove)),
            notes=f"Pruned revision: {notes}"
        )

        return {
            "role_arn": role_arn,
            "original_revision": rev_before,
            "hardened_revision": rev_after,
            "removed_actions": sorted(list(unused_to_remove)),
            "hardened_policy": new_policy,
            "status": "success"
        }

    def rollback(self, role_arn: str, target_revision: Optional[int] = None) -> Dict[str, Any]:
        """Rolls back role policy to a previous snapshot."""
        if target_revision is not None:
            rev_data = self.vault.get_revision(role_arn, target_revision)
        else:
            history = self.vault.get_history(role_arn)
            if len(history) < 2:
                return {
                    "role_arn": role_arn,
                    "status": "error",
                    "message": "No previous revision available for rollback."
                }
            # Pick the second latest revision (the state before last prune)
            prev_num = history[1]["revision_num"]
            rev_data = self.vault.get_revision(role_arn, prev_num)

        if not rev_data:
            return {
                "role_arn": role_arn,
                "status": "error",
                "message": f"Target revision {target_revision} not found."
            }

        # Store rollback as new head revision for auditable history
        new_rev = self.vault.store_revision(
            role_arn=role_arn,
            policy_data=rev_data["policy_data"],
            removed_actions=[],
            notes=f"Rolled back to revision {rev_data['revision_num']}"
        )

        return {
            "role_arn": role_arn,
            "status": "success",
            "restored_revision": rev_data["revision_num"],
            "new_head_revision": new_rev,
            "policy_data": rev_data["policy_data"]
        }
