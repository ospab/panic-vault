"use strict";
const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

// ── App state (persisted bits survive restart) ──
const state = {
  vaultPath: "",
  headerPath: "",
  mountDrive: localStorage.getItem("pv.mountDrive") || "",
  mountHeader: localStorage.getItem("pv.mountHeader") || "",
};
function setMount(drive, header) {
  state.mountDrive = drive || "";
  state.mountHeader = header || "";
  if (drive) { localStorage.setItem("pv.mountDrive", drive); localStorage.setItem("pv.mountHeader", header || ""); }
  else { localStorage.removeItem("pv.mountDrive"); localStorage.removeItem("pv.mountHeader"); }
}

// ── Helpers ──
function toast(msg, kind) {
  const box = $("toasts");
  const t = document.createElement("div");
  t.className = "toast " + (kind || "");
  t.textContent = msg;
  box.appendChild(t);
  setTimeout(() => { t.style.opacity = "0"; setTimeout(() => t.remove(), 200); }, 3400);
}
function loading(on, text) {
  $("loading-text").textContent = text || "Working…";
  $("loading").classList.toggle("hidden", !on);
}
function confirmDialog(title, body, okText, danger) {
  return new Promise((resolve) => {
    $("modal-title").textContent = title;
    $("modal-body").textContent = body;
    const ok = $("modal-ok"), cancel = $("modal-cancel");
    ok.textContent = okText || "Confirm";
    ok.className = "btn " + (danger ? "danger" : "primary");
    $("modal").classList.remove("hidden");
    const done = (v) => { $("modal").classList.add("hidden"); ok.onclick = null; cancel.onclick = null; resolve(v); };
    ok.onclick = () => done(true);
    cancel.onclick = () => done(false);
  });
}

const SCREENS = ["screen-license", "screen-home", "screen-flow", "screen-vault", "screen-mounted"];
function showScreen(id) {
  SCREENS.forEach((s) => $(s).classList.toggle("hidden", s !== id));
  const pill = $("status-pill");
  if (id === "screen-vault") { pill.textContent = "Unlocked"; pill.className = "tb-status on"; }
  else if (id === "screen-mounted") { pill.textContent = "Mounted"; pill.className = "tb-status on"; }
  else { pill.textContent = "Locked"; pill.className = "tb-status"; }
}
function showStep(id) {
  showScreen("screen-flow");
  document.querySelectorAll("#screen-flow .step").forEach((s) => s.classList.toggle("hidden", s.id !== id));
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}
function esc(s) { return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function driveLetter(p) { const m = /^([A-Za-z]):/.exec(p || ""); return m ? m[1].toUpperCase() : null; }

// ── Password eye toggles (delegated) ──
document.addEventListener("click", (e) => {
  const eye = e.target.closest("[data-eye]");
  if (!eye) return;
  const input = eye.parentElement.querySelector("input");
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  eye.classList.toggle("on", show);
});

// ── Native path pickers (data-pick) ──
const PICKERS = {
  "of-vault":  () => invoke("pick_open_file", { title: "Select vault.bin" }),
  "of-header": () => invoke("pick_open_file", { title: "Select header (.hdr)" }),
  "ofl-header":() => invoke("pick_open_file", { title: "Select header (.hdr)" }),
  "cf-vault":  () => invoke("pick_save_vault"),
  "cf-header": () => invoke("pick_save_header"),
  "cfl-header":() => invoke("pick_save_header"),
};
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-pick]");
  if (!b) return;
  const id = b.dataset.pick;
  try {
    const p = await PICKERS[id]();
    if (p) { $(id).value = p; if (id === "cf-vault" || id === "cf-header") checkSameDrive(); }
  } catch (err) { toast(String(err), "err"); }
});

// ── Flow navigation ──
document.addEventListener("click", (e) => {
  const g = e.target.closest("[data-goto]");
  if (g) { showStep(g.dataset.goto); return; }
  const back = e.target.closest("[data-back]");
  if (back) {
    const to = back.dataset.back;
    if (to === "home") showScreen("screen-home");
    else showStep(to);
  }
});

// ── Drive letters ──
const LETTERS = ["Z:", "Y:", "X:", "W:", "V:", "U:", "T:", "S:", "R:"];
function fillLetters(sel) {
  sel.innerHTML = "";
  for (const l of LETTERS) { const o = document.createElement("option"); o.value = l; o.textContent = l; sel.appendChild(o); }
}
["ofl-letter", "cfl-letter"].forEach((id) => fillLetters($(id)));

// ── Drive enumeration ──
async function loadDrives(selectId, keepAuto) {
  const sel = $(selectId);
  try {
    loading(true, "Reading drives…");
    const drives = await invoke("list_usb_drives");
    loading(false);
    sel.innerHTML = "";
    if (keepAuto) { const o = document.createElement("option"); o.value = "auto"; o.textContent = "Auto-detect (recommended)"; sel.appendChild(o); }
    if (!drives.length && !keepAuto) { const o = document.createElement("option"); o.value = ""; o.textContent = "No devices found"; sel.appendChild(o); }
    for (const d of drives) {
      const o = document.createElement("option");
      o.value = d.path;
      o.textContent = `${d.label} · ${d.fs_type}${d.is_removable ? "" : " · fixed"}`;
      sel.appendChild(o);
    }
  } catch (err) { loading(false); toast(String(err), "err"); }
}
$("ofl-refresh").addEventListener("click", () => loadDrives("ofl-device", true));
$("cfl-refresh").addEventListener("click", () => loadDrives("cfl-device", false));

// ── License ──
async function refreshLicense() {
  try {
    const st = await invoke("license_status");
    const el = $("lic-status");
    if (st.state === "licensed") el.textContent = `Licensed to ${st.licensee || "you"} · ${st.edition || "pro"}`;
    else if (st.state === "trial") el.textContent = `Trial — ${st.days_left}d ${st.hours_left}h remaining`;
    else el.textContent = st.reason || "Trial expired";
    $("machine-id").textContent = await invoke("license_machine_id");
    return st;
  } catch (err) { $("lic-status").textContent = String(err); return null; }
}
$("lic-activate").addEventListener("click", async () => {
  const key = $("lic-key").value.trim();
  if (!key) return toast("Enter a license key", "err");
  try {
    const st = await invoke("license_activate", { key });
    $("lic-key").value = "";
    toast(`Activated: ${st.licensee || "licensed"}`, "ok");
    await refreshLicense();
    showScreen("screen-home");
  } catch (err) { toast(String(err), "err"); }
});
$("lic-continue").addEventListener("click", () => showScreen("screen-home"));
$("home-license").addEventListener("click", async () => { await refreshLicense(); showScreen("screen-license"); });

// ── Home ──
$("home-open").addEventListener("click", () => showStep("s-open-type"));
$("home-create").addEventListener("click", () => showStep("s-create-type"));

// Recents
function loadRecents() {
  let list = [];
  try { list = JSON.parse(localStorage.getItem("pv.recents") || "[]"); } catch { list = []; }
  const wrap = $("recent-wrap"), box = $("recent-list");
  box.innerHTML = "";
  if (!list.length) { wrap.classList.add("hidden"); return; }
  wrap.classList.remove("hidden");
  for (const r of list.slice(0, 5)) {
    const el = document.createElement("div");
    el.className = "recent-item";
    el.innerHTML = `<span class="r-name">${esc(r.vault)}</span><span class="r-tag">${r.kind}</span>`;
    el.onclick = () => {
      if (r.kind === "file") { showStep("s-open-file"); $("of-vault").value = r.vault; $("of-header").value = r.header || ""; }
      else { showStep("s-open-flash"); $("ofl-header").value = r.header || ""; }
    };
    box.appendChild(el);
  }
}
function pushRecent(kind, vault, header) {
  let list = [];
  try { list = JSON.parse(localStorage.getItem("pv.recents") || "[]"); } catch { list = []; }
  list = list.filter((r) => r.vault !== vault);
  list.unshift({ kind, vault, header });
  localStorage.setItem("pv.recents", JSON.stringify(list.slice(0, 8)));
}

// ── Open: file ──
$("of-open").addEventListener("click", async () => {
  const vault = $("of-vault").value, header = $("of-header").value, pw = $("of-pw").value;
  if (!vault || !header) return toast("Select the vault and header files", "err");
  try {
    loading(true, "Opening vault…");
    await invoke("open_vault", { vaultPath: vault, headerPath: header, password: pw });
    loading(false);
    $("of-pw").value = "";
    pushRecent("file", vault, header);
    await showVault();
  } catch (err) { loading(false); toast(String(err), "err"); }
});
$("of-mount").addEventListener("click", () => doMount($("of-vault").value, $("of-header").value, $("of-pw").value, "Z:", "of-pw"));

// ── Open: flash ──
$("ofl-mount").addEventListener("click", () => {
  const dev = $("ofl-device").value || "auto";
  doMount(dev, $("ofl-header").value, $("ofl-pw").value, $("ofl-letter").value, "ofl-pw");
});

async function doMount(vaultPath, header, pw, drive, pwField) {
  if (!vaultPath || !header) return toast("Select the device/vault and header", "err");
  try {
    loading(true, "Mounting…");
    await invoke("mount_drive", { vaultPath, headerPath: header, password: pw, drive });
    loading(false);
    if (pwField) $(pwField).value = "";
    pushRecent(vaultPath.startsWith("\\\\") || vaultPath === "auto" ? "flash" : "file", vaultPath, header);
    setMount(drive, header);
    showMounted(drive);
  } catch (err) { loading(false); toast(String(err), "err"); }
}

// ── Create: file ──
function checkSameDrive() {
  const v = driveLetter($("cf-vault").value), h = driveLetter($("cf-header").value);
  $("cf-warn").classList.toggle("hidden", !(v && h && v === h));
}
$("cf-pw").addEventListener("input", (e) => {
  const pw = e.target.value; let score = 0;
  if (pw.length > 7) score++; if (pw.length > 11) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++; if (/[^A-Za-z0-9]/.test(pw)) score++;
  const pct = [0, 20, 40, 60, 80, 100][score];
  const col = score <= 1 ? "var(--danger)" : score <= 3 ? "#e0a03a" : "var(--ok)";
  const bar = $("cf-meter"); bar.style.width = pct + "%"; bar.style.background = pw ? col : "transparent";
});
$("cf-create").addEventListener("click", async () => {
  const vault = $("cf-vault").value, header = $("cf-header").value, pw = $("cf-pw").value;
  const size = parseInt($("cf-size").value, 10) || 0;
  if (!vault || !header) return toast("Choose vault and header locations", "err");
  if (!pw) return toast("Set a password", "err");
  if (size < 1) return toast("Size must be at least 1 MB", "err");
  try {
    loading(true, "Creating vault…");
    await invoke("create_vault", { vaultPath: vault, headerPath: header, password: pw, sizeMb: size });
    loading(false);
    $("cf-pw").value = "";
    pushRecent("file", vault, header);
    toast("Vault created", "ok");
    await showVault();
  } catch (err) { loading(false); toast(String(err), "err"); }
});

// ── Create: flash ──
$("cfl-create").addEventListener("click", async () => {
  const dev = $("cfl-device").value, header = $("cfl-header").value, pw = $("cfl-pw").value, letter = $("cfl-letter").value;
  if (!dev) return toast("Select a device", "err");
  if (!header) return toast("Choose a header location (off the flash)", "err");
  if (!pw) return toast("Set a password", "err");
  const ok = await confirmDialog("Erase this device?", `Everything on ${dev} will be permanently erased and replaced with an encrypted vault. This cannot be undone.`, "Erase and create", true);
  if (!ok) return;
  try {
    loading(true, "Erasing and creating… this can take a while");
    await invoke("create_raw_vault", { devicePath: dev, headerPath: header, password: pw });
    loading(true, "Mounting…");
    await invoke("mount_drive", { vaultPath: dev, headerPath: header, password: pw, drive: letter });
    loading(false);
    $("cfl-pw").value = "";
    pushRecent("flash", dev, header);
    setMount(letter, header);
    toast("Vault created and mounted", "ok");
    showMounted(letter);
  } catch (err) { loading(false); toast(String(err), "err"); }
});

// ── Vault screen (in-app file manager) ──
async function showVault() {
  try {
    const st = await invoke("status");
    if (!st.open) return checkState();
    state.vaultPath = st.vault_path; state.headerPath = st.header_path;
    $("v-vault").textContent = st.vault_path;
    $("v-header").textContent = st.header_path;
    showScreen("screen-vault");
    await loadFiles();
  } catch (err) { toast(String(err), "err"); }
}
async function loadFiles() {
  const files = await invoke("list_files");
  const tb = $("v-files"); tb.innerHTML = "";
  $("v-empty").classList.toggle("hidden", files.length > 0);
  $("v-count").textContent = files.length + (files.length === 1 ? " file" : " files");
  for (const f of files) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td class="name">${esc(f.name)}</td><td class="r">${fmtSize(f.size)}</td><td class="acts"></td>`;
    const acts = tr.querySelector(".acts");
    const ex = document.createElement("button"); ex.className = "btn subtle"; ex.textContent = "Extract"; ex.onclick = () => extract(f.name); acts.appendChild(ex);
    const rm = document.createElement("button"); rm.className = "btn ghost"; rm.textContent = "Remove"; rm.onclick = () => removeFile(f.name); acts.appendChild(rm);
    tb.appendChild(tr);
  }
}
$("v-add").addEventListener("click", async () => {
  try {
    const paths = await invoke("pick_files");
    if (!paths || !paths.length) return;
    loading(true, "Adding files…");
    await invoke("add_files", { paths });
    loading(false);
    toast(`${paths.length} file(s) added`, "ok");
    await loadFiles();
  } catch (err) { loading(false); toast(String(err), "err"); }
});
async function extract(name) {
  try {
    const dir = await invoke("pick_dest_dir");
    if (!dir) return;
    const out = await invoke("extract_file", { name, destDir: dir });
    toast("Extracted to " + out, "ok");
  } catch (err) { toast(String(err), "err"); }
}
async function removeFile(name) {
  const ok = await confirmDialog("Remove file", `Remove "${name}" from the vault?`, "Remove", true);
  if (!ok) return;
  try { await invoke("remove_file", { name }); await loadFiles(); }
  catch (err) { toast(String(err), "err"); }
}
$("v-lock").addEventListener("click", async () => {
  await invoke("lock_vault");
  toast("Vault locked", "ok");
  showScreen("screen-home");
});
$("v-panic").addEventListener("click", async () => {
  const ok = await confirmDialog("Burn the header?", "The header will be overwritten with random data and keys wiped from memory. Without the header the vault cannot be opened. This is irreversible.", "Burn header", true);
  if (!ok) return;
  await invoke("panic_burn");
  toast("Header destroyed", "err");
  showScreen("screen-home");
});

// ── Settings ──
$("v-settings").addEventListener("click", () => {
  $("s-old").value = ""; $("s-new").value = ""; $("s-size").value = "";
  $("settings").classList.remove("hidden");
});
$("s-close").addEventListener("click", () => $("settings").classList.add("hidden"));
$("s-save").addEventListener("click", async () => {
  const oldPw = $("s-old").value, newPw = $("s-new").value, size = parseInt($("s-size").value, 10) || 0;
  if (!newPw && !size) return toast("Nothing to change", "err");
  if (newPw && !oldPw) return toast("Enter the current password", "err");
  try {
    loading(true, "Applying…");
    await invoke("settings_change", { vaultPath: state.vaultPath, headerPath: state.headerPath, oldPw, newPw, newSizeMb: size });
    loading(false);
    $("settings").classList.add("hidden");
    toast("Settings updated", "ok");
  } catch (err) { loading(false); toast(String(err), "err"); }
});

// ── Mounted screen ──
function showMounted(drive) {
  const d = drive || state.mountDrive || "the drive";
  $("m-title").textContent = "Mounted at " + d;
  showScreen("screen-mounted");
}
$("m-explorer").addEventListener("click", () => invoke("open_explorer", { drive: state.mountDrive || "Z:" }).catch((e) => toast(String(e), "err")));
$("m-unmount").addEventListener("click", async () => {
  try { loading(true, "Unmounting…"); await invoke("unmount_drive"); loading(false); setMount("", ""); toast("Unmounted", "ok"); showScreen("screen-home"); }
  catch (err) { loading(false); toast(String(err), "err"); }
});
$("m-panic").addEventListener("click", async () => {
  const ok = await confirmDialog("Burn the header?", "The drive will be unmounted and the header overwritten with random data. Without the header the vault cannot be opened. This is irreversible.", "Burn header", true);
  if (!ok) return;
  try { await invoke("panic_burn_mounted", { headerPath: state.mountHeader }); setMount("", ""); toast("Header destroyed, drive unmounted", "err"); showScreen("screen-home"); }
  catch (err) { toast(String(err), "err"); }
});

// ── Boot / router ──
async function checkState() {
  try {
    const st = await invoke("status");
    if (st.open) return showVault();
  } catch {}
  try {
    if (await invoke("is_mounted")) return showMounted(state.mountDrive);
  } catch {}
  showScreen("screen-home");
}
async function boot() {
  loadRecents();
  const lic = await refreshLicense();
  try { if ((await invoke("status")).open) return showVault(); } catch {}
  try { if (await invoke("is_mounted")) return showMounted(state.mountDrive); } catch {}
  if (lic && lic.state === "licensed") showScreen("screen-home");
  else showScreen("screen-license");
}
document.addEventListener("DOMContentLoaded", boot);
if (document.readyState !== "loading") boot();
