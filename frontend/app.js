let usersState = [];
let rolesState = {};
let logsState = [];

const usersTbody = document.getElementById("users-tbody");
const logsTbody = document.getElementById("logs-tbody");
const targetUserSelect = document.getElementById("target-user-select");
const newRoleSelect = document.getElementById("new-role-select");
const reasonInput = document.getElementById("reason-input");
const assignForm = document.getElementById("assign-form");
const assignSubmitBtn = document.getElementById("assign-submit-btn");
const statusBanner = document.getElementById("status-banner");
const chainBadge = document.getElementById("audit-chain-badge");
const selectAllCheckbox = document.getElementById("select-all-users");

const filterUserInput = document.getElementById("filter-user");
const filterRoleSelect = document.getElementById("filter-role");
const filterDateInput = document.getElementById("filter-date");

function showBanner(message, type) {
  statusBanner.textContent = message;
  statusBanner.className = `banner ${type}`;
}

function getCheckedUserIds() {
  return Array.from(document.querySelectorAll(".user-row-check:checked")).map((cb) => cb.value);
}

function syncSubmitState() {
  const checkedIds = getCheckedUserIds();
  const singleId = targetUserSelect.value;
  const chosenRole = newRoleSelect.value;

  if (!chosenRole || (checkedIds.length === 0 && !singleId)) {
    assignSubmitBtn.disabled = false;
    return;
  }

  if (checkedIds.length === 0 && singleId) {
    const user = usersState.find((u) => u.user_id === singleId);
    assignSubmitBtn.disabled = Boolean(user && user.role === chosenRole);
  } else {
    assignSubmitBtn.disabled = false;
  }
}

function renderUsers() {
  usersTbody.innerHTML = "";
  const previousSelection = targetUserSelect.value;
  targetUserSelect.innerHTML = '<option value="">-- Select a user --</option>';

  usersState.forEach((u) => {
    const tr = document.createElement("tr");
    const permsHtml = (u.permissions || [])
      .map((p) => `<span class="perm-pill">${p}</span>`)
      .join("");

    tr.innerHTML = `
      <td><input type="checkbox" class="user-row-check" value="${u.user_id}" aria-label="Select ${u.username}" /></td>
      <td><code>${u.user_id}</code></td>
      <td>${u.username}</td>
      <td>${u.email}</td>
      <td><span class="role-badge role-${u.role}">${u.role}</span></td>
      <td>${permsHtml}</td>
    `;
    usersTbody.appendChild(tr);

    const opt = document.createElement("option");
    opt.value = u.user_id;
    opt.textContent = `${u.username} (${u.user_id}) — ${u.role}`;
    targetUserSelect.appendChild(opt);
  });

  targetUserSelect.value = previousSelection;
  document.querySelectorAll(".user-row-check").forEach((cb) => {
    cb.addEventListener("change", syncSubmitState);
  });
  syncSubmitState();
}

function renderRolesDropdown() {
  const previousRole = newRoleSelect.value;
  newRoleSelect.innerHTML = '<option value="">-- Select a role --</option>';
  Object.keys(rolesState).forEach((roleKey) => {
    const opt = document.createElement("option");
    opt.value = roleKey;
    opt.textContent = rolesState[roleKey].name || roleKey;
    newRoleSelect.appendChild(opt);
  });
  newRoleSelect.value = previousRole;
}

function renderLogs() {
  const userQuery = filterUserInput.value.trim().toLowerCase();
  const roleQuery = filterRoleSelect.value.trim().toLowerCase();
  const dateQuery = filterDateInput.value.trim().toLowerCase();

  const filtered = [...logsState]
    .reverse()
    .filter((entry) => {
      const matchUser =
        !userQuery ||
        (entry.target_user_id || "").toLowerCase().includes(userQuery) ||
        (entry.actor_id || "").toLowerCase().includes(userQuery);
      const matchRole =
        !roleQuery ||
        (entry.new_role || "").toLowerCase() === roleQuery ||
        (entry.old_role || "").toLowerCase() === roleQuery;
      const matchDate = !dateQuery || (entry.timestamp || "").toLowerCase().includes(dateQuery);
      return matchUser && matchRole && matchDate;
    });

  logsTbody.innerHTML = "";
  if (filtered.length === 0) {
    logsTbody.innerHTML = '<tr><td colspan="6">No matching audit log records found.</td></tr>';
    return;
  }

  filtered.forEach((entry) => {
    const shortHash = (entry.entry_hash || "").slice(0, 12);
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${entry.timestamp}</td>
      <td><code>${entry.actor_id}</code></td>
      <td><code>${entry.target_user_id}</code></td>
      <td>${entry.old_role} &rarr; <strong>${entry.new_role}</strong></td>
      <td>${entry.reason || "-"}</td>
      <td><code title="${entry.entry_hash || ""}">${shortHash}</code></td>
    `;
    logsTbody.appendChild(tr);
  });
}

async function refreshAll() {
  const [usersRes, rolesRes, logsRes, verifyRes] = await Promise.all([
    fetch("/users"),
    fetch("/roles"),
    fetch("/logs"),
    fetch("/verify-audit"),
  ]);

  const usersJson = await usersRes.json();
  const rolesJson = await rolesRes.json();
  const logsJson = await logsRes.json();
  const verifyJson = await verifyRes.json();

  usersState = usersJson.users || [];
  rolesState = rolesJson.roles || {};
  logsState = logsJson.logs || [];

  renderUsers();
  renderRolesDropdown();
  renderLogs();

  if (verifyJson.valid) {
    chainBadge.textContent = `Audit Chain Verified (SHA-256) • ${logsState.length} entries`;
    chainBadge.className = "chain-badge verified";
  } else {
    chainBadge.textContent = `Audit Chain Compromised: ${verifyJson.message}`;
    chainBadge.className = "chain-badge tampered";
  }
}

assignForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const checkedIds = getCheckedUserIds();
  const selectedUserId = targetUserSelect.value;
  const newRole = newRoleSelect.value;
  const reason = reasonInput.value.trim() || "Updated via Compliance UI";

  if (!newRole || (checkedIds.length === 0 && !selectedUserId)) {
    showBanner("Please select at least one target user and a valid role.", "error");
    return;
  }

  let endpoint = "/assign-role";
  let payload = {
    actor_id: "admin_ui",
    user_id: selectedUserId,
    new_role: newRole,
    reason,
  };

  if (checkedIds.length > 0) {
    endpoint = "/bulk-assign";
    payload = {
      actor_id: "admin_ui",
      assignments: checkedIds.map((uid) => ({ user_id: uid, new_role: newRole })),
      reason,
    };
  }

  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();

  if (!res.ok) {
    showBanner(data.error || "Role update rejected.", "error");
    return;
  }

  selectAllCheckbox.checked = false;
  reasonInput.value = "";
  showBanner(data.message || "Role assignment applied and logged.", "success");
  await refreshAll();
});

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

document.getElementById("export-csv-btn").addEventListener("click", () => {
  const header = "user_id,username,email,role\n";
  const rows = usersState
    .map((u) => `${u.user_id},${u.username},${u.email},${u.role}`)
    .join("\n");
  const blob = new Blob([header + rows + "\n"], { type: "text/csv;charset=utf-8;" });
  triggerDownload(blob, "roles_snapshot.csv");
});

document.getElementById("export-json-btn").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(usersState, null, 2)], { type: "application/json" });
  triggerDownload(blob, "roles_snapshot.json");
});

selectAllCheckbox.addEventListener("change", (event) => {
  document.querySelectorAll(".user-row-check").forEach((cb) => {
    cb.checked = event.target.checked;
  });
  syncSubmitState();
});

targetUserSelect.addEventListener("change", syncSubmitState);
newRoleSelect.addEventListener("change", syncSubmitState);
filterUserInput.addEventListener("input", renderLogs);
filterRoleSelect.addEventListener("change", renderLogs);
filterDateInput.addEventListener("input", renderLogs);

refreshAll();