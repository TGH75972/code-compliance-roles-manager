PERM_TO_FLAG = {
    "read_findings": "PLUGIN_DB_READ",
    "examine_license": "PLUGIN_DB_READ",
    "add_comments": "PLUGIN_DB_WRITE",
    "sign_off_clearance": "PLUGIN_DB_WRITE",
    "approve_decision": "PLUGIN_DB_ADMIN",
    "view_audit_log": "PLUGIN_DB_READ",
    "export_reports": "PLUGIN_DB_READ",
}

FLAG_RANK = {
    "PLUGIN_DB_NONE": 0,
    "PLUGIN_DB_READ": 1,
    "PLUGIN_DB_WRITE": 2,
    "PLUGIN_DB_ADMIN": 3,
}


def to_fossology_flag(permissions):
    top_flag = "PLUGIN_DB_NONE"
    for perm in permissions:
        mapped = PERM_TO_FLAG.get(perm, "PLUGIN_DB_NONE")
        if FLAG_RANK[mapped] > FLAG_RANK[top_flag]:
            top_flag = mapped
    return top_flag


def build_fossology_user(user_item, permissions):
    flag = to_fossology_flag(permissions)
    return {
        "user_pk": user_item.get("user_id"),
        "user_name": user_item.get("username"),
        "user_email": user_item.get("email"),
        "role": user_item.get("role"),
        "user_perm": FLAG_RANK[flag],
        "fossology_flag": flag,
    }