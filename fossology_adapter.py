PLUGIN_DB_NONE = 0
PLUGIN_DB_READ = 1
PLUGIN_DB_WRITE = 2
PLUGIN_DB_ADMIN = 3

PERMISSION_RANK_MAP = {
    "read_findings": PLUGIN_DB_READ,
    "examine_license": PLUGIN_DB_READ,
    "view_audit_log": PLUGIN_DB_READ,
    "export_reports": PLUGIN_DB_READ,
    "add_comments": PLUGIN_DB_WRITE,
    "sign_off_clearance": PLUGIN_DB_ADMIN,
    "approve_decision": PLUGIN_DB_ADMIN,
}

FLAG_NAMES = {
    PLUGIN_DB_NONE: "PLUGIN_DB_NONE",
    PLUGIN_DB_READ: "PLUGIN_DB_READ",
    PLUGIN_DB_WRITE: "PLUGIN_DB_WRITE",
    PLUGIN_DB_ADMIN: "PLUGIN_DB_ADMIN",
}


def map_permissions_to_fossology_perm(permissions):
    highest = PLUGIN_DB_NONE
    for perm in permissions:
        rank = PERMISSION_RANK_MAP.get(perm, PLUGIN_DB_NONE)
        if rank > highest:
            highest = rank
    return highest


def build_fossology_user(user_record, permissions):
    perm_level = map_permissions_to_fossology_perm(permissions)
    raw_id = str(user_record.get("user_id", "0"))
    numeric_pk = int("".join(ch for ch in raw_id if ch.isdigit()) or "0")
    return {
        "user_pk": numeric_pk,
        "user_name": user_record.get("username", ""),
        "user_email": user_record.get("email", ""),
        "user_perm": perm_level,
        "fossology_flag": FLAG_NAMES[perm_level],
    }