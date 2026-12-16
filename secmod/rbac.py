from .domain import (
    OPERATOR_ACTIONS,
    PERMISSIONS,
    POLICY_WRITE,
    Policy,
    Session,
    deny,
    invalid,
)


def inherited_roles(policy: Policy, roles: set[str]) -> set[str]:
    result = set(roles)
    pending = list(roles)
    while pending:
        senior = pending.pop()
        for parent, junior in policy.hierarchy:
            if parent == senior and junior not in result:
                result.add(junior)
                pending.append(junior)
    return result


def authorized_roles(policy: Policy, uid: int) -> set[str]:
    assigned = {role for user, role in policy.assignments if user == uid}
    return inherited_roles(policy, assigned)


def permissions(policy: Policy, roles: set[str]) -> set[tuple[str, str]]:
    return {
        permission
        for role in inherited_roles(policy, roles)
        for permission in policy.roles[role]
    }


def has_conflict(roles: set[str], pairs: set[tuple[str, str]]) -> bool:
    return any(set(pair) <= roles for pair in pairs)


def check_activation(policy: Policy, uid: int, roles: set[str]) -> None:
    if not roles <= authorized_roles(policy, uid):
        deny("ROLE_NOT_ASSIGNED")
    if has_conflict(inherited_roles(policy, roles), policy.dsd):
        deny("DSD_CONFLICT")


def session_valid(policy: Policy, session: Session) -> bool:
    user = policy.users.get(session.uid)
    return bool(
        user
        and user.enabled
        and session.roles <= authorized_roles(policy, session.uid)
        and not has_conflict(
            inherited_roles(policy, set(session.roles)), policy.dsd
        )
    )


def authorize(policy: Policy, session: Session, permission: tuple) -> None:
    if permission not in permissions(policy, set(session.roles)):
        deny("NO_PERMISSION")


def validate_policy(policy: Policy) -> None:
    roles = set(policy.roles)
    if any(user.uid != uid for uid, user in policy.users.items()):
        invalid("INVALID_USER")
    if len({user.name for user in policy.users.values()}) != len(policy.users):
        invalid("DUPLICATE_USER")
    if any(not grants <= PERMISSIONS for grants in policy.roles.values()):
        invalid("INVALID_PERMISSION")
    if any(
        uid not in policy.users or role not in roles
        for uid, role in policy.assignments
    ):
        invalid("INVALID_ASSIGNMENT")
    for pair in policy.hierarchy | policy.ssd | policy.dsd:
        if len(pair) != 2 or pair[0] == pair[1] or not set(pair) <= roles:
            invalid("INVALID_ROLE_REFERENCE")
    for senior, junior in policy.hierarchy:
        if senior in inherited_roles(policy, {junior}):
            invalid("HIERARCHY_CYCLE")
    available_admin = False
    for uid, user in policy.users.items():
        authorized = authorized_roles(policy, uid)
        if has_conflict(authorized, policy.ssd):
            invalid("SSD_CONFLICT")
        grants = permissions(policy, authorized)
        if POLICY_WRITE in grants and any(
            action in OPERATOR_ACTIONS for action, _ in grants
        ):
            invalid("ADMIN_OPERATOR_CONFLICT")
        if user.enabled:
            available_admin = available_admin or any(
                POLICY_WRITE in permissions(policy, {role})
                and not has_conflict(
                    inherited_roles(policy, {role}), policy.dsd
                )
                for role in authorized
            )
    if not available_admin:
        invalid("LAST_ADMIN")
