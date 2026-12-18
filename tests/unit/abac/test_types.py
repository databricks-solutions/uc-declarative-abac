from __future__ import annotations

from abac.types import (
    ABSTRACT_PRIVILEGE_MAP,
    AbstractedPrivilegeType,
    PrivilegeType,
)

_SECRET_PRIVILEGES = frozenset(
    {
        PrivilegeType.CREATE_SECRET,
        PrivilegeType.READ_SECRET,
        PrivilegeType.WRITE_SECRET,
    }
)


def test_types_abstract_privilege_map_never_includes_secret_privileges():
    """No abstraction in ABSTRACT_PRIVILEGE_MAP expands to a secret privilege."""
    for abstraction, expanded in ABSTRACT_PRIVILEGE_MAP.items():
        assert expanded.isdisjoint(_SECRET_PRIVILEGES), (
            f"{abstraction} expands to secret privileges: "
            f"{expanded & _SECRET_PRIVILEGES}"
        )


def test_types_abstract_privilege_map_read_includes_read_feature():
    """The read abstraction includes READ_FEATURE."""
    assert (
        PrivilegeType.READ_FEATURE
        in ABSTRACT_PRIVILEGE_MAP[AbstractedPrivilegeType.READ]
    )


def test_types_abstract_privilege_map_create_includes_feature_and_service():
    """The create abstraction includes CREATE_FEATURE and CREATE_SERVICE."""
    expanded = ABSTRACT_PRIVILEGE_MAP[AbstractedPrivilegeType.CREATE]

    assert PrivilegeType.CREATE_FEATURE in expanded
    assert PrivilegeType.CREATE_SERVICE in expanded
