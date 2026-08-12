const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

let toastTimer = null;
function toast(msg, kind) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (kind || "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 3600);
}

function driveOf(p) {
  const m = /^([A-Za-z]):/.exec(p || "");
  return m ? m[1].toUpperCase() : null;
}

function checkSameDrive() {
  const v = driveOf($("c_vault").value);
  const h = driveOf($("c_header").value);
  const warn = $("c_warn");
  if (v && h && v === h) {
    warn.textContent =
      "vault.bin и заголовок на одном диске (" + v + ":) — разделение обнуляется, " +
      "остаётся только защита паролем. Смысл anti-forensic теряется.";
    warn.classList.remove("hidden");
  } else {
    warn.classList.add("hidden");
  }
}

// --- Табы ---
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tabpane").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    $("tab-" + tab.dataset.tab).classList.add("active");
  });
});

// --- Кнопки «Обзор…» ---
const pickers = {
  c_vault_save: async () => setVal("c_vault", await invoke("pick_save_vault")),
  c_header_save: async () => setVal("c_header", await invoke("pick_save_header")),
  o_vault_open: async () =>
    setVal("o_vault", await invoke("pick_open_file", { title: "Выберите vault.bin" })),
  o_header_open: async () =>
    setVal("o_header", await invoke("pick_open_file", { title: "Выберите заголовок" })),
};
document.querySelectorAll("[data-pick]").forEach((b) => {
  b.addEventListener("click", () => pickers[b.dataset.pick]());
});
function setVal(id, val) {
  if (val) {
    $(id).value = val;
    checkSameDrive();
  }
}
$("c_vault").addEventListener("input", checkSameDrive);
$("c_header").addEventListener("input", checkSameDrive);

// --- Создать ---
$("btn_create").addEventListener("click", async () => {
  try {
    await invoke("create_vault", {
      vaultPath: $("c_vault").value,
      headerPath: $("c_header").value,
      password: $("c_pw").value,
      sizeMb: parseInt($("c_size").value, 10) || 0,
    });
    $("c_pw").value = "";
    toast("Хранилище создано", "ok");
    await refresh();
  } catch (e) {
    toast(String(e), "err");
  }
});

// --- Открыть ---
$("btn_open").addEventListener("click", async () => {
  try {
    await invoke("open_vault", {
      vaultPath: $("o_vault").value,
      headerPath: $("o_header").value,
      password: $("o_pw").value,
    });
    $("o_pw").value = "";
    toast("Хранилище открыто", "ok");
    await refresh();
  } catch (e) {
    toast(String(e), "err");
  }
});

// --- Добавить файлы ---
$("btn_add").addEventListener("click", async () => {
  try {
    const paths = await invoke("pick_files");
    if (!paths || paths.length === 0) return;
    await invoke("add_files", { paths });
    toast(paths.length + " файл(ов) добавлено", "ok");
    await loadFiles();
  } catch (e) {
    toast(String(e), "err");
  }
});

// --- Закрыть ---
$("btn_lock").addEventListener("click", async () => {
  await invoke("lock_vault");
  toast("Закрыто, ключи очищены", "ok");
  await refresh();
});

// --- Паника ---
$("btn_panic").addEventListener("click", async () => {
  if (!confirm("СЖЕЧЬ заголовок? Данные станут недоступны без него. Действие необратимо.")) return;
  await invoke("panic_burn");
  toast("Заголовок уничтожен, сессия убита", "err");
  await refresh();
});

// --- Список файлов ---
async function loadFiles() {
  const files = await invoke("list_files");
  const tbody = $("filelist");
  tbody.innerHTML = "";
  $("empty").classList.toggle("hidden", files.length > 0);
  $("u_count").textContent = files.length + " файл(ов)";
  for (const f of files) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td>${escapeHtml(f.name)}</td>` +
      `<td class="right">${fmtSize(f.size)}</td>` +
      `<td class="actions"></td>`;
    const actions = tr.querySelector(".actions");

    const ex = document.createElement("button");
    ex.className = "ghost";
    ex.textContent = "Извлечь";
    ex.onclick = () => extract(f.name);
    actions.appendChild(ex);

    const del = document.createElement("button");
    del.className = "ghost";
    del.textContent = "Удалить";
    del.onclick = () => remove(f.name);
    actions.appendChild(del);

    tbody.appendChild(tr);
  }
}

async function extract(name) {
  try {
    const dir = await invoke("pick_dest_dir");
    if (!dir) return;
    const out = await invoke("extract_file", { name, destDir: dir });
    toast("Извлечено: " + out, "ok");
  } catch (e) {
    toast(String(e), "err");
  }
}

async function remove(name) {
  if (!confirm("Удалить «" + name + "» из хранилища?")) return;
  try {
    await invoke("remove_file", { name });
    await loadFiles();
  } catch (e) {
    toast(String(e), "err");
  }
}

// --- Обновление состояния ---
async function refresh() {
  const st = await invoke("status");
  $("statusline").textContent = st.open ? "открыто" : "закрыто";
  $("locked").classList.toggle("hidden", st.open);
  $("unlocked").classList.toggle("hidden", !st.open);
  if (st.open) {
    $("u_vault").textContent = st.vault_path;
    $("u_header").textContent = st.header_path;
    await loadFiles();
  }
}

function fmtSize(n) {
  if (n < 1024) return n + " Б";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " КБ";
  return (n / 1024 / 1024).toFixed(1) + " МБ";
}
function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

refresh();
