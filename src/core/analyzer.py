"""Policy analyzer and action-matching engine for AWS IAM policies."""

import fnmatch
from typing import Any, Dict, List, Set


class PolicyAnalyzer:
    """Analyzes IAM statements, resolves wildcards, and detects unutilized permissions."""

    @staticmethod
    def normalize_actions(action_field: Any) -> List[str]:
        """Normalizes IAM Action field into a list of lowercase action strings."""
        if isinstance(action_field, str):
            return [action_field.strip().lower()]
        elif isinstance(action_field, list):
            return [str(a).strip().lower() for a in action_field]
        return []

    @staticmethod
    def extract_allowed_actions(policy: Dict[str, Any]) -> List[str]:
        """Extracts all actions granted in 'Allow' statements."""
        allowed: Set[str] = set()
        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        for stmt in statements:
            effect = stmt.get("Effect", "")
            if effect == "Allow":
                actions = PolicyAnalyzer.normalize_actions(stmt.get("Action", []))
                allowed.update(actions)
        return sorted(list(allowed))

    @staticmethod
    def action_matches(pattern: str, action: str) -> bool:
        """Checks if an IAM action pattern (e.g. 's3:*', 'ec2:describe*') matches a specific action."""
        pattern = pattern.lower()
        action = action.lower()
        return fnmatch.fnmatch(action, pattern)

    @staticmethod
    def audit_least_privilege(
        policy: Dict[str, Any],
        used_actions: List[str]
    ) -> Dict[str, Any]:
        """Compares allowed permissions against observed used permissions.
        
        Returns:
            Dict containing granted_count, used_count, unused_actions,
            and privilege_ratio.
        """
        allowed = PolicyAnalyzer.extract_allowed_actions(policy)
        normalized_used = [u.strip().lower() for u in used_actions]

        # Determine which allowed actions were actually used
        matched_used: Set[str] = set()
        unmatched_allowed: Set[str] = set()

        for pattern in allowed:
            # Check if this allowed pattern covers any of the used actions
            covered_actions = [u for u in normalized_used if PolicyAnalyzer.action_matches(pattern, u)]
            if covered_actions:
                matched_used.update(covered_actions)
            else:
                unmatched_allowed.add(pattern)

        granted_count = len(allowed)
        used_count = len(matched_used)
        unused_actions = sorted(list(unmatched_allowed))
        
        privilege_ratio = round((used_count / granted_count) * 100, 2) if granted_count > 0 else 100.0

        return {
            "granted_actions": allowed,
            "used_actions": sorted(list(matched_used)),
            "unused_actions": unused_actions,
            "privilege_utilization_pct": privilege_ratio,
            "overprivileged": len(unused_actions) > 0
        }
