"""domain compilation, diffing, and reconciliation."""

from abac.resources.domains.compiler import (
    compile_desired_domains,
)
from abac.resources.domains.differ import compute_domain_diff
from abac.resources.domains.executor import (
    execute_domain_diff,
)
from abac.resources.domains.state import (
    Domain,
    DomainDiff,
    DomainIcon,
)

__all__ = [
    "Domain",
    "DomainDiff",
    "DomainIcon",
    "compile_desired_domains",
    "compute_domain_diff",
    "execute_domain_diff",
]
