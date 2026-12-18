from __future__ import annotations

from abac.resources.privileges.compiler import (
    compile_desired_privileges,
    is_active_grant_policy,
    match_grant_policy_privileges,
    resolve_grant_policy_privileges,
)
from abac.resources.privileges.differ import compute_privilege_diff
from abac.resources.privileges.executor import execute_privilege_diff
from abac.resources.privileges.state import (
    PrivilegeDiff,
    SecurablePrivilege,
)
from abac.types import AbstractedPrivilegeType

__all__ = [
    "AbstractedPrivilegeType",
    "PrivilegeDiff",
    "SecurablePrivilege",
    "compile_desired_privileges",
    "compute_privilege_diff",
    "execute_privilege_diff",
    "is_active_grant_policy",
    "match_grant_policy_privileges",
    "resolve_grant_policy_privileges",
]
