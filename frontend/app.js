let currentUsers = [];
let currentLogs = [];

function showBanner(text) {
  const el = document.getElementById("status-banner");
  el.textContent = text;
  el.classList.remove("hidden");
}

async function refreshState() {
  const [usersRes, logsRes, verifyRes] = await Promise.all([
    fetch("/users"),
    fetch("/logs"),
    fetch("/verify-audit"),
  ]);

  const usersData = await usersRes.json();
  const logsData = await logsRes.json();
  const verifyData = await verifyRes.json();

  currentUsers = usersData.users || [];
  currentLogs = logsData.logs || [];

  renderUsers();
  renderLogs();
  renderChainBadge(verifyData);
}

function renderUsers() {
  const tbody = document.querySelector("#users-table tbody");
  tbody.innerHTML = "";
  currentUsers.forEach((u) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><input type="checkbox" class="user-check" data-uid="${u.user_id}" /></td>
      <td>${u.user_id}</td>
      <td>${u.username}</td>
      <td>${u.role}</td>
    `;
    tbody.appendChild(tr);
  });
}

function renderLogs() {
  const tbody = document.querySelector("#logs-table tbody");
  tbody.innerHTML = "";
  [...currentLogs].reverse().forEach((entry) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${entry.timestamp || ""}</td>
      <td>${entry.actor_id || ""}</td>
      <td>${entry.target_user_id || ""}</td>
      <td>${entry.old_role || ""}</td>
      <td>${entry.new_role || ""}</td>
      <td><code>${(entry.entry_hash || "").slice(0, 12)}...</code></td>
    `;
    tbody.appendChild(tr);
  });
}

function renderChainBadge(verifyData) {
  const badge = document.getElementById("chain-badge");
  if (verifyData.valid) {
    badge.textContent = "Audit Chain Verified (SHA-256)";
    badge.className = "badge badge-ok";
  } else {
    badge.textContent = "Audit Chain Warning";
    badge.className = "badge badge-fail";
  }
}

document.getElementById("bulk-apply-btn").addEventListener("click", async () => {
  const role = document.getElementById("bulk-role-select").value;
  const checked = [...document.querySelectorAll(".user-check:checked")].map((el) => ({
    user_id: el.dataset.uid,
    role,
  }));

  if (!role || checked.length === 0) {
    showBanner("Select a role and at least one user.");
    return;
  }

  const res = await fetch("/bulk-assign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ actor_id: "admin_ui", updates: checked }),
  });
  const out = await res.json();
  showBanner(out.success ? `Updated ${checked.length} user(s).` : out.result);
  await refreshState();
});

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

document.getElementById("export-json-btn").addEventListener("click", () => {
  downloadFile("roles_snapshot.json", JSON.stringify(currentUsers, null, 2), "application/json");
});

document.getElementById("export-csv-btn").addEventListener("click", () => {
  const rows = ["user_id,username,email,role"];
  currentUsers.forEach((u) => {
    rows.push(`${u.user_id},${u.username},${u.email || ""},${u.role}`);
  });
  downloadFile("roles_snapshot.csv", rows.join("\n"), "text/csv");
});

refreshState();