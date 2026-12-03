// Panic Vault — логика интерфейса. Ключи и пароли не хранятся здесь дольше одного вызова:
// всё криптографическое состояние живёт в Rust.
"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (name) => `<svg><use href="#i-${name}"/></svg>`;

let S = null;            // настройки
let INFO = null;         // app_info
let STATUS = { open: false };
let MOUNTS = [];
let lang = "ru";
const isTouch = () => window.matchMedia("(max-width: 760px)").matches;

// ─── Локализация ────────────────────────────────────────────────────────────────

function t(key, ...args) {
  const d = I18N.js[lang] || I18N.js.ru;
  let s = d[key] ?? I18N.js.ru[key] ?? key;
  args.forEach((a, i) => (s = s.replace(`{${i}}`, a)));
  return s;
}

function applyI18n() {
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    if (el.dataset.ru === undefined) el.dataset.ru = el.textContent;
    const k = el.dataset.i18n;
    el.textContent = lang === "ru" ? el.dataset.ru : I18N.en[k] ?? el.dataset.ru;
  });
  document.querySelectorAll("button > span[data-i18n]").forEach((sp) => { sp.parentElement.title = sp.textContent; });
  document.querySelectorAll("[data-i18n-ph]").forEach((el) => {
    if (el.dataset.ruPh === undefined) el.dataset.ruPh = el.placeholder;
    el.placeholder = lang === "ru" ? el.dataset.ruPh : I18N.en[el.dataset.i18nPh] ?? el.dataset.ruPh;
  });
}

function errText(e) {
  const s = String(e?.message ?? e ?? "");
  if (lang !== "ru") return s;
  for (const [en, ru] of I18N.errors) if (s.includes(en)) return ru;
  return s;
}

function fmtSize(n) {
  if (n == null) return "";
  const u = ["b", "kb", "mb", "gb", "tb"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${i === 0 ? n : n.toFixed(n < 10 ? 1 : 0)} ${t("units." + u[i])}`;
}

function fmtTime(sec) {
  if (!sec) return "";
  return new Date(sec * 1000).toLocaleString(lang === "ru" ? "ru-RU" : "en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

const baseName = (p) => String(p || "").split(/[\\/]/).pop();
/** Имя хранилища для показа: заданное пользователем, иначе имя файла без «.pv». */
const vaultName = (path) =>
  (S?.recent || []).find((r) => r.vault === path)?.name || baseName(path).replace(/\.pv$/i, "") || path;
/** Том во внутренней памяти приложения (Android) — полный путь пользователю ни о чём не говорит. */
const isLocalPath = (p) => INFO?.platform === "android" && /[\\/]vaults[\\/][^\\/]+\.pvh?$/i.test(String(p || ""));
const shownPath = (p) => (isLocalPath(p) ? t("vprops.internal") : p);

// ─── Уведомления, занятость ─────────────────────────────────────────────────────

function toast(msg, kind = "ok") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.innerHTML = `${icon(kind === "err" ? "alert" : "check")}<span>${esc(msg)}</span>`;
  $("toasts").appendChild(el);
  el.addEventListener("click", () => el.remove());
  setTimeout(() => el.remove(), kind === "err" ? 7000 : 3500);
}

function busy(on, text = "") {
  $("busy").hidden = !on;
  $("busy-text").textContent = text;
  if (!on || text) { $("prog").hidden = true; $("busy-spin").hidden = false; }
  if (!on) $("close-ask").hidden = true;
}

// Прогресс долгих операций (событие `progress` от бэкенда). Полоса заполняется только по
// реальным данным: записанным байтам или номеру шага; шаг без измеримого объёма (Argon2id)
// показывается бегущей полосой без процентов.
function showProgress(p) {
  if ($("busy").hidden || !p || !p.stage) return;
  $("prog").hidden = false;
  $("busy-spin").hidden = true;
  $("busy-text").textContent = "";
  $("prog-stage").textContent = t("progress." + p.stage);
  $("prog-step").textContent = p.steps > 1 ? t("progress.step", p.step, p.steps) : "";
  const fill = $("prog-fill");
  let frac = null;
  if (p.total > 0) frac = Math.min(1, p.done / p.total);
  if (p.steps > 1) frac = ((p.step - 1) + (frac ?? 0)) / p.steps;
  const bytes = p.total > 0;
  fill.classList.toggle("indet", frac === null);
  if (frac !== null) fill.style.width = `${Math.max(2, frac * 100).toFixed(1)}%`;
  else fill.style.width = "";
  $("prog-num").textContent = bytes
    ? `${t("progress.of", fmtSize(Math.min(p.done, p.total)), fmtSize(p.total))} · ${Math.floor(Math.min(1, p.done / p.total) * 100)}%`
    : p.done > 0 ? fmtSize(p.done) : "";
  $("prog-item").textContent = p.item ? baseName(p.item) : "";
}

/** Вызвать команду с индикатором и показом ошибки. Возвращает результат или бросает. */
async function call(cmd, args = {}, busyText = null) {
  if (busyText) busy(true, busyText);
  try {
    return await invoke(cmd, args);
  } catch (e) {
    toast(errText(e), "err");
    throw e;
  } finally {
    if (busyText) busy(false);
  }
}

// ─── Модальные окна ─────────────────────────────────────────────────────────────

let modalClose = null;

function openModal({ title, body, buttons = [], wide = false, onClose }) {
  $("m-title").textContent = title;
  const mb = $("m-body");
  mb.innerHTML = "";
  if (typeof body === "string") mb.innerHTML = body; else mb.appendChild(body);
  $("modal").classList.toggle("wide", wide);
  const foot = $("m-foot");
  foot.innerHTML = "";
  const close = () => {
    $("modal-bg").hidden = true;
    modalClose = null;
    mb.innerHTML = ""; // пароли не остаются в DOM
    onClose && onClose();
  };
  for (const b of buttons) {
    const el = document.createElement("button");
    el.className = `btn ${b.cls || ""}`;
    el.textContent = b.label;
    if (b.id) el.id = b.id;
    el.addEventListener("click", async () => {
      if (b.onClick) {
        const r = await b.onClick();
        if (r === false) return;
      }
      close();
    });
    foot.appendChild(el);
  }
  $("modal-bg").hidden = false;
  modalClose = close;
  setTimeout(() => mb.querySelector("input:not([readonly]):not([type=checkbox]), select")?.focus(), 30);
  return { body: mb, close };
}

$("m-close").addEventListener("click", () => modalClose && modalClose());
$("modal-bg").addEventListener("mousedown", (e) => { if (e.target === $("modal-bg")) modalClose && modalClose(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && modalClose && !hkRecording) modalClose(); });

function confirmModal(title, text, okLabel, danger = false) {
  return new Promise((resolve) => {
    let ok = false;
    openModal({
      title, body: `<p>${esc(text)}</p>`,
      buttons: [
        { label: t("common.cancel"), cls: "ghost" },
        { label: okLabel, cls: danger ? "danger" : "primary", onClick: () => { ok = true; } },
      ],
      onClose: () => resolve(ok),
    });
  });
}

function promptModal(title, label, value = "") {
  return new Promise((resolve) => {
    let res = null;
    const m = openModal({
      title, body: `<div class="field"><label>${esc(label)}</label><input class="inp" id="pm-v" value="${esc(value)}"></div>`,
      buttons: [
        { label: t("common.cancel"), cls: "ghost" },
        { label: t("common.ok"), cls: "primary", onClick: () => { res = $("pm-v").value.trim() || null; } },
      ],
      onClose: () => resolve(res),
    });
    const inp = m.body.querySelector("#pm-v");
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") $("m-foot").lastChild.click(); });
    setTimeout(() => { const dot = value.lastIndexOf("."); inp.setSelectionRange(0, dot > 0 ? dot : value.length); }, 40);
  });
}

// Поля форм
function fieldPick(id, label, { optional = false, value = "", hint = "" } = {}) {
  return `<div class="field"><label>${esc(label)}${optional ? `<small>${t("common.optional")}</small>` : ""}</label>
    <div class="pick"><input class="inp" id="${id}" readonly value="${esc(value)}" placeholder="${esc(t("common.browse"))}">
    ${optional ? `<button class="icon-btn" data-clear="${id}" type="button">${icon("x")}</button>` : ""}
    <button class="btn sm" data-pick="${id}" type="button">${t("common.choose")}</button></div>
    ${hint ? `<div class="strength-text">${esc(hint)}</div>` : ""}</div>`;
}

function fieldPw(id, label, meter = false) {
  return `<div class="field"><label>${esc(label)}</label><div class="pw"><input class="inp" type="password" id="${id}" autocomplete="off">
    <button class="icon-btn" type="button" data-eye="${id}">${icon("eye")}</button></div>
    ${meter ? `<div class="strength" id="${id}-m"><i></i><i></i><i></i><i></i></div><div class="strength-text" id="${id}-t"></div>` : ""}</div>`;
}

/** Подключить кнопки выбора файлов. pickers: id → () => Promise<string|null>. */
function bindForm(root, pickers) {
  root.querySelectorAll("[data-pick]").forEach((b) => {
    const id = b.dataset.pick;
    const go = async () => { const v = await pickers[id]?.(); if (v) { $(id).value = v; $(id).dispatchEvent(new Event("change")); } };
    b.addEventListener("click", go);
    $(id).addEventListener("click", go);
  });
  root.querySelectorAll("[data-clear]").forEach((b) => b.addEventListener("click", () => { $(b.dataset.clear).value = ""; }));
  root.querySelectorAll("[data-eye]").forEach((b) => {
    b.tabIndex = -1;
    b.title = lang === "ru" ? "Показать пароль" : "Show password";
    b.addEventListener("mousedown", (e) => e.preventDefault()); // не забирать фокус у поля
    b.addEventListener("click", () => {
      const i = $(b.dataset.eye);
      const show = i.type === "password";
      i.type = show ? "text" : "password";
      b.innerHTML = icon(show ? "eye-off" : "eye");
      b.title = show ? (lang === "ru" ? "Скрыть пароль" : "Hide password") : (lang === "ru" ? "Показать пароль" : "Show password");
    });
  });
  root.querySelectorAll(".strength").forEach((m) => {
    const id = m.id.slice(0, -2);
    $(id).addEventListener("input", () => {
      const s = pwScore($(id).value);
      m.className = `strength s${s}`;
      $(id + "-t").textContent = t("pw." + s);
    });
  });
}

function pwScore(p) {
  if (!p) return 0;
  let classes = [/[a-zа-яё]/, /[A-ZА-ЯЁ]/, /\d/, /[^\wа-яёА-ЯЁ]/].filter((r) => r.test(p)).length;
  const len = [...p].length;
  if (len < 8) return 1;
  if (len < 11 && classes < 3) return 2;
  if (len >= 16 || (len >= 12 && classes >= 3)) return 4;
  return 3;
}

const pickOpen = (title) => () => invoke("pick_open", { title });
const pickSave = (title, name) => () => invoke("pick_save", { title, name: typeof name === "function" ? name() : name });

function letterOptions(selected) {
  return invoke("free_letters").then((ls) => {
    const pref = selected || S.default_drive;
    if (pref && !ls.includes(pref)) ls = [pref, ...ls];
    return ls.map((l) => `<option value="${l}" ${l === pref ? "selected" : ""}>${l}</option>`).join("");
  });
}

// ─── Навигация ──────────────────────────────────────────────────────────────────

let currentView = "vaults";
function showView(v) {
  currentView = v;
  document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
  document.querySelectorAll(".view").forEach((s) => s.classList.toggle("active", s.id === "view-" + v));
  if (v === "vaults") renderVaults();
  if (v === "files") refreshFiles();
  if (v === "drives") refreshDrives();
  if (v === "settings") renderSettings();
  if (v === "about") renderAbout();
}
document.querySelectorAll(".nav-btn").forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
document.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => showView(b.dataset.goto)));

// ─── Хранилища ──────────────────────────────────────────────────────────────────

async function renderVaults() {
  const list = $("vault-list");
  let items = [...(S.recent || [])];
  if (INFO.platform === "android") {
    const local = await invoke("list_local_vaults").catch(() => []);
    for (const l of local) if (!items.some((r) => r.vault === l.vault)) items.push({ kind: "file", vault: l.vault, header: l.header, keyfile: "", name: l.name, local: true, size: l.size });
    items.forEach((r) => { const l = local.find((x) => x.vault === r.vault); if (l) { r.local = true; r.size = l.size; } });
  }
  list.innerHTML = "";
  $("vault-empty").hidden = items.length > 0;
  for (const r of items) {
    const mounted = MOUNTS.find((m) => m.device.toLowerCase() === r.vault.toLowerCase());
    const isOpen = STATUS.open && STATUS.vault_path === r.vault;
    const el = document.createElement("div");
    el.className = "vault-item";
    const kindIco = r.kind === "flash" ? "usb" : "vault";
    el.innerHTML = `
      <div class="vi-ico ${r.kind === "flash" ? "flash" : ""} ${mounted || isOpen ? "on" : ""}">${icon(isOpen ? "unlock" : kindIco)}</div>
      <div class="vi-main"><b>${esc(r.name || vaultName(r.vault))}${mounted ? `<span class="vi-tag">${esc(mounted.letter)}:</span>` : ""}${isOpen ? `<span class="vi-tag">${t("open.tag")}</span>` : ""}</b>
        <small>${esc(r.vault === "auto" ? t("open.auto") : shownPath(r.vault))}${r.size ? " · " + fmtSize(r.size) : ""}${r.used ? " · " + fmtTime(r.used) : ""}</small></div>
      <div class="vi-actions"></div>`;
    const act = el.querySelector(".vi-actions");
    const btn = (label, ic, cls, fn) => {
      const b = document.createElement("button");
      b.className = `btn sm ${cls}`;
      b.innerHTML = `${icon(ic)}<span>${esc(label)}</span>`;
      b.addEventListener("click", fn);
      act.appendChild(b);
    };
    if (mounted) {
      btn(t("drives.open"), "open", "", () => invoke("open_path", { path: mounted.letter + ":\\" }));
      btn(t("drives.unmount"), "x", "", () => unmountDrive(mounted.letter, false));
    } else if (isOpen) {
      btn(t("files.openDir"), "files", "primary", () => showView("files"));
    } else {
      btn(t("recent.open"), "unlock", "primary", () => openUnlock(r, "app"));
      if (INFO.platform === "windows") btn(t("recent.mount"), "drive", "", () => openUnlock(r, "drive"));
    }
    const rm = document.createElement("button");
    rm.className = "icon-btn";
    rm.innerHTML = icon(r.local ? "trash" : "x");
    rm.title = r.local ? t("common.delete") : t("common.remove");
    rm.addEventListener("click", async () => {
      if (r.local) {
        if (!(await confirmModal(t("common.delete"), t("local.delete", r.name), t("common.delete"), true))) return;
        await call("delete_local_vault", { vault: r.vault });
        await call("recent_remove", { vault: r.vault }).then((s) => (S = s)).catch(() => {});
        await refreshStatus();
      } else {
        S = await call("recent_remove", { vault: r.vault });
      }
      renderVaults();
    });
    act.appendChild(rm);
    list.appendChild(el);
  }
}

$("act-open").addEventListener("click", () => openUnlock(null, "app"));
$("act-create").addEventListener("click", openCreate);
$("act-flash").addEventListener("click", openFlash);
$("act-import").addEventListener("click", openImport);

/** Окно разблокировки: mode = "app" (файлы в приложении) или "drive" (диск Windows). */
async function openUnlock(prefill, mode) {
  const r = prefill || { kind: "file", vault: "", header: "", keyfile: "" };
  const win = INFO.platform === "windows";
  let flash = win && r.kind === "flash";
  let device = flash ? r.vault : "";
  let devs = null;
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `
    ${win ? `<div class="tabs" id="u-tabs"><button data-m="app">${icon("files")}${t("open.inApp")}</button><button data-m="drive">${icon("drive")}${t("open.asDrive")}</button></div>
      <label class="check-row"><label class="cb"><input type="checkbox" id="u-flash" ${flash ? "checked" : ""}><i></i></label>${t("open.isFlash")}</label>` : ""}
    <div id="u-file-box" style="display:contents">${fieldPick("u-vault", t("open.vault"), { value: flash ? "" : r.vault })}</div>
    <div class="field" id="u-dev-box" style="display:none"><label>${t("open.flashDevice")}<button class="btn ghost sm" type="button" id="u-refresh" style="height:22px">${icon("refresh")}${t("flash.refresh")}</button></label>
      <div class="dev-list" id="u-devs"></div></div>
    ${fieldPick("u-header", t("open.header"), { value: r.header })}
    ${fieldPick("u-key", t("open.keyfile"), { optional: true, value: r.keyfile })}
    ${fieldPw("u-pw", t("open.password"))}
    <div class="two" id="u-drive-opts" ${mode === "drive" ? "" : "hidden"}>
      <div class="field"><label>${t("open.letter")}</label><select class="sel" id="u-letter"></select></div>
      <div class="field"><label>&nbsp;</label><label class="check-row"><label class="cb"><input type="checkbox" id="u-ro" ${S.read_only_mount ? "checked" : ""}><i></i></label>${t("open.ro")}</label></div>
    </div>`;
  let m = mode;
  const submit = async () => {
    const vaultPath = flash ? device : $("u-vault").value, headerPath = $("u-header").value, keyfilePath = $("u-key").value, password = $("u-pw").value;
    if (flash && (!device || (device === "auto" && m !== "drive"))) { toast(t("open.pickFlash"), "err"); return false; }
    if (m === "drive") {
      const letter = await call("mount_vault", { vaultPath, headerPath, keyfilePath, password, drive: $("u-letter").value, readOnly: $("u-ro").checked }, t("open.mountBusy")).catch(() => null);
      if (!letter) return false;
      toast(t("open.mounted", letter));
      await refreshDrives();
      renderVaults();
    } else {
      const st = await call("open_vault", { vaultPath, headerPath, keyfilePath, password }, t("open.busy")).catch(() => null);
      if (!st) return false;
      S = await invoke("get_settings");
      STATUS = st;
      cwd = "";
      toast(t("open.done"));
      showView("files");
    }
  };
  const md = openModal({
    title: t("open.title"), body,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, { label: mode === "drive" ? t("open.mountBtn") : t("open.btn"), cls: "primary", id: "u-go", onClick: submit }],
  });
  bindForm(md.body, { "u-vault": pickOpen(t("open.vault")), "u-header": pickOpen(t("open.header")), "u-key": pickOpen(t("open.keyfile")) });
  $("u-vault").addEventListener("change", () => {
    const v = $("u-vault").value;
    if (!$("u-header").value && /\.pv$/i.test(v)) $("u-header").value = v.replace(/\.pv$/i, ".pvh");
  });
  $("u-pw").addEventListener("keydown", (e) => { if (e.key === "Enter") $("u-go").click(); });

  /** Список устройств вместо поля файла. «Найти автоматически» — только для подключения диском. */
  const renderDevs = () => {
    const box = $("u-devs");
    if (!box) return;
    if (!devs) { box.innerHTML = `<div class="strength-text">${t("flash.reading")}</div>`; return; }
    const items = (m === "drive" ? [{ path: "auto", label: t("open.auto"), auto: true }] : []).concat(devs);
    if (device === "auto" && m !== "drive") device = "";
    if (!device) {
      const raw = devs.filter((d) => d.is_removable && d.fs_type === "RAW");
      device = raw.length === 1 ? raw[0].path : m === "drive" ? "auto" : "";
    }
    box.innerHTML = items.length ? "" : `<div class="strength-text">${t("flash.none")}</div>`;
    for (const d of items) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "dev" + (d.path === device ? " on" : "");
      b.innerHTML = d.auto
        ? `${icon("refresh")}<div><b>${esc(d.label)}</b><small>${esc(t("open.isFlash"))}</small></div>`
        : `${icon("usb")}<div><b>${esc(d.label)}</b><small>${esc(d.path)} · ${fmtSize(d.size_bytes)} · ${esc(d.fs_type)}${d.is_removable ? "" : " · " + t("flash.fixed")}</small></div>`;
      b.addEventListener("click", () => { device = d.path; box.querySelectorAll(".dev").forEach((x) => x.classList.toggle("on", x === b)); });
      box.appendChild(b);
    }
  };
  const loadDevs = async () => {
    devs = null;
    renderDevs();
    devs = await call("list_usb_drives").catch(() => []);
    renderDevs();
  };
  const setFlash = (on) => {
    flash = on;
    $("u-file-box").style.display = on ? "none" : "contents";
    $("u-dev-box").style.display = on ? "" : "none";
    if (on && !devs) loadDevs();
  };
  if (win) {
    $("u-letter").innerHTML = await letterOptions();
    $("u-flash").addEventListener("change", (e) => setFlash(e.target.checked));
    $("u-refresh").addEventListener("click", loadDevs);
  }
  const setMode = (x) => {
    m = x;
    md.body.querySelectorAll("#u-tabs button").forEach((b) => b.classList.toggle("on", b.dataset.m === x));
    $("u-drive-opts").hidden = x !== "drive";
    $("u-go").textContent = x === "drive" ? t("open.mountBtn") : t("open.btn");
    if (flash && devs) renderDevs();
  };
  md.body.querySelectorAll("#u-tabs button").forEach((b) => b.addEventListener("click", () => setMode(b.dataset.m)));
  setMode(mode);
  setFlash(flash);
  if (r.vault && r.header) setTimeout(() => $("u-pw").focus(), 40);
}

const KDF_NAMES = { standard: "kdf.standard", strong: "kdf.strong", paranoid: "kdf.paranoid" };

async function openCreate() {
  const android = INFO.platform === "android";
  const sizes = [64, 256, 1024, 4096];
  let size = 256;
  let createdKey = "";
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `
    <div class="field"><label>${t("create.name")}</label><input class="inp" id="c-name" value="${lang === "ru" ? "Личное" : "Personal"}" maxlength="40"></div>
    <div class="field"><label>${t("create.size")}</label>
      <div class="chips" id="c-sizes">${sizes.map((s) => `<button type="button" data-s="${s}" class="${s === size ? "on" : ""}">${fmtSize(s * 1048576)}</button>`).join("")}
      <button type="button" data-s="custom">${t("create.custom")}</button></div>
      <input class="inp" id="c-custom" type="number" min="16" value="512" hidden></div>
    ${android ? "" : fieldPick("c-vault", t("create.vault"))}
    ${android ? "" : fieldPick("c-header", t("create.header"))}
    <div class="two">${fieldPw("c-pw", t("create.password"), true)}${fieldPw("c-pw2", t("create.password2"))}</div>
    <div class="field"><label>${t("create.keyfile")}<small>${t("common.optional")}</small></label>
      <div class="pick"><input class="inp" id="c-key" readonly placeholder="—">
      <button class="icon-btn" data-clear="c-key" type="button">${icon("x")}</button>
      <button class="btn sm" type="button" id="c-key-new">${icon("key")}${t("create.newKey")}</button>
      <button class="btn sm" data-pick="c-key" type="button">${t("common.choose")}</button></div></div>
`;
  const name = () => ($("c-name").value.trim() || "vault").replace(/[\\/:*?"<>|]/g, "_");
  const md = openModal({
    title: t("create.title"), body, wide: true,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, {
      label: t("common.create"), cls: "primary", onClick: async () => {
        const pw = $("c-pw").value;
        if ([...pw].length < 8) { toast(t("create.weak"), "err"); return false; }
        if (pw !== $("c-pw2").value) { toast(t("create.mismatch"), "err"); return false; }
        const sizeMb = size === "custom" ? parseInt($("c-custom").value, 10) || 0 : size;
        let vaultPath, headerPath;
        if (android) {
          vaultPath = await call("suggest_vault_path", { name: name() });
          headerPath = vaultPath.replace(/\.pv$/, ".pvh");
        } else {
          vaultPath = $("c-vault").value; headerPath = $("c-header").value;
        }
        const st = await call("create_vault", { vaultPath, headerPath, keyfilePath: $("c-key").value, password: pw, sizeMb, name: $("c-name").value.trim() || "PANICVAULT" }, t("create.busy")).catch(() => null);
        if (!st) return false;
        STATUS = st; cwd = "";
        S = await invoke("get_settings");
        toast(t("create.done"));
        showView("files");
      },
    }],
  });
  bindForm(md.body, {
    "c-vault": pickSave(t("create.vault"), () => name() + ".pv"),
    "c-header": pickSave(t("create.header"), () => name() + ".pvh"),
    "c-key": pickOpen(t("create.keyfile")),
  });
  $("c-vault")?.addEventListener("change", () => { if (!$("c-header").value) $("c-header").value = $("c-vault").value.replace(/\.pv$/i, "") + ".pvh"; });
  md.body.querySelectorAll("#c-sizes button").forEach((b) => b.addEventListener("click", () => {
    md.body.querySelectorAll("#c-sizes button").forEach((x) => x.classList.toggle("on", x === b));
    size = b.dataset.s === "custom" ? "custom" : parseInt(b.dataset.s, 10);
    $("c-custom").hidden = size !== "custom";
  }));
  $("c-key-new").addEventListener("click", async () => {
    const dest = await invoke("pick_save", { title: t("keyfile.title"), name: name() + ".key" });
    if (!dest) return;
    await call("create_keyfile", { dest });
    createdKey = dest;
    $("c-key").value = dest;
    toast(t("keyfile.done"));
  });
}

async function openFlash() {
  let selected = "";
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `
    <div class="note danger">${esc(t("flash.warn"))}</div>
    <div class="field"><label>${t("flash.device")}<button class="btn ghost sm" type="button" id="fl-refresh" style="height:22px">${icon("refresh")}${t("flash.refresh")}</button></label>
      <div class="dev-list" id="fl-devs"></div></div>
    ${fieldPick("fl-header", t("create.header"))}
    <div class="two">${fieldPw("fl-pw", t("create.password"), true)}${fieldPw("fl-pw2", t("create.password2"))}</div>
    ${fieldPick("fl-key", t("create.keyfile"), { optional: true })}
    <label class="check-row"><label class="cb"><input type="checkbox" id="fl-ok"><i></i></label>${t("flash.confirm")}</label>`;
  const md = openModal({
    title: t("flash.title"), body, wide: true,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, {
      label: t("common.create"), cls: "danger", onClick: async () => {
        const pw = $("fl-pw").value;
        if (!selected) { toast(t("flash.none"), "err"); return false; }
        if ([...pw].length < 8) { toast(t("create.weak"), "err"); return false; }
        if (pw !== $("fl-pw2").value) { toast(t("create.mismatch"), "err"); return false; }
        if (!$("fl-ok").checked) { $("fl-ok").parentElement.parentElement.style.color = "var(--danger)"; return false; }
        const header = $("fl-header").value, key = $("fl-key").value;
        const ok = await call("create_raw_vault", { devicePath: selected, headerPath: header, keyfilePath: key, password: pw }, t("flash.busy")).then(() => true).catch(() => false);
        if (!ok) return false;
        S = await invoke("get_settings");
        toast(t("flash.done"));
        renderVaults();
        setTimeout(() => openUnlock({ kind: "flash", vault: selected, header, keyfile: key }, "app"), 100);
      },
    }],
  });
  bindForm(md.body, { "fl-header": pickSave(t("create.header"), "flash.pvh"), "fl-key": pickOpen(t("create.keyfile")) });
  const load = async () => {
    const box = $("fl-devs");
    box.innerHTML = `<div class="strength-text">${t("flash.reading")}</div>`;
    const devs = await call("list_usb_drives").catch(() => []);
    if (!$("fl-devs")) return;
    box.innerHTML = devs.length ? "" : `<div class="strength-text">${t("flash.none")}</div>`;
    for (const d of devs) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "dev";
      b.innerHTML = `${icon("usb")}<div><b>${esc(d.label)}</b><small>${esc(d.path)} · ${fmtSize(d.size_bytes)} · ${esc(d.fs_type)}${d.is_removable ? "" : " · " + t("flash.fixed")}</small></div>`;
      b.addEventListener("click", () => { selected = d.path; box.querySelectorAll(".dev").forEach((x) => x.classList.toggle("on", x === b)); });
      box.appendChild(b);
    }
  };
  $("fl-refresh").addEventListener("click", load);
  load();
}

async function openImport() {
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `<p>${esc(t("import.d"))}</p>
    <div class="field"><label>${t("create.name")}</label><input class="inp" id="im-name" value="vault"></div>
    ${fieldPick("im-vault", t("import.vault"))}${fieldPick("im-header", t("import.header"))}`;
  const md = openModal({
    title: t("import.title"), body,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, {
      label: t("common.ok"), cls: "primary", onClick: async () => {
        const ok = await call("import_vault", { name: $("im-name").value.trim() || "vault", vaultSrc: $("im-vault").value, headerSrc: $("im-header").value }, t("import.busy")).then(() => true).catch(() => false);
        if (!ok) return false;
        toast(t("import.done"));
        renderVaults();
      },
    }],
  });
  bindForm(md.body, { "im-vault": pickOpen(t("import.vault")), "im-header": pickOpen(t("import.header")) });
}

// ─── Файлы ──────────────────────────────────────────────────────────────────────

let cwd = "";
let entries = [];
let selection = new Set();
let lastClicked = null;

async function refreshStatus() {
  STATUS = await invoke("vault_status");
  $("nav-files-dot").hidden = !STATUS.open;
  return STATUS;
}

async function refreshFiles() {
  // Сразу показать известное состояние, не дожидаясь ответа бэкенда.
  $("files-locked").hidden = !!STATUS.open;
  $("files-open").hidden = !STATUS.open;
  await refreshStatus();
  $("files-locked").hidden = STATUS.open;
  $("files-open").hidden = !STATUS.open;
  if (!STATUS.open) { closePreview(); return; }
  $("vb-name").textContent = vaultName(STATUS.vault_path);
  $("vb-name").title = shownPath(STATUS.vault_path);
  const used = STATUS.total_bytes - STATUS.free_bytes;
  $("vb-usage").style.width = STATUS.total_bytes ? `${Math.max(1, (used / STATUS.total_bytes) * 100)}%` : "0";
  $("vb-usage-text").textContent = STATUS.total_bytes ? t("files.free", fmtSize(STATUS.free_bytes), fmtSize(STATUS.total_bytes)) : fmtSize(STATUS.container_bytes);
  $("legacy-banner").hidden = STATUS.layout !== "legacy";
  if (STATUS.layout !== "fat") {
    entries = [];
    renderFiles();
    if (STATUS.layout === "ntfs") $("ft-empty").querySelector("p").textContent = t("files.ntfs");
    return;
  }
  try {
    entries = await invoke("fs_list", { path: cwd });
  } catch (e) {
    if (cwd) { cwd = ""; return refreshFiles(); }
    toast(errText(e), "err");
    entries = [];
  }
  selection = new Set([...selection].filter((n) => entries.some((e) => e.name === n)));
  renderFiles();
}

function kindOf(name) {
  const ext = name.split(".").pop().toLowerCase();
  if (["png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "ico", "avif"].includes(ext)) return "image";
  if (["mp4", "webm", "mov", "mkv", "avi", "mp3", "wav", "ogg", "flac", "m4a"].includes(ext)) return "media";
  if (["txt", "md", "log", "json", "csv", "xml", "ini", "cfg", "yml", "yaml", "toml", "html", "css", "js", "ts", "rs", "py", "c", "h", "cpp", "java", "sh", "bat", "ps1"].includes(ext)) return "text";
  if (["zip", "rar", "7z", "tar", "gz", "bz2", "xz"].includes(ext)) return "archive";
  return "file";
}
const MIME = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", bmp: "image/bmp", svg: "image/svg+xml", ico: "image/x-icon", avif: "image/avif", mp4: "video/mp4", webm: "video/webm", mov: "video/mp4", mp3: "audio/mpeg", wav: "audio/wav", ogg: "audio/ogg", flac: "audio/flac", m4a: "audio/mp4" };

// Служебные папки, которые Windows создаёт на подключённом диске.
const SYSTEM_NAMES = new Set(["$recycle.bin", "system volume information"]);

function sortedEntries() {
  const q = $("f-search").value.trim().toLowerCase();
  const by = $("f-sort").value;
  let list = entries.filter((e) => (!q || e.name.toLowerCase().includes(q)) && (S.show_hidden || (!e.name.startsWith(".") && !SYSTEM_NAMES.has(e.name.toLowerCase()))));
  const cmpName = (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
  list.sort((a, b) => {
    if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
    if (by === "size") return b.size - a.size || cmpName(a, b);
    if (by === "date") return b.modified.localeCompare(a.modified) || cmpName(a, b);
    if (by === "type") return kindOf(a.name).localeCompare(kindOf(b.name)) || a.name.split(".").pop().localeCompare(b.name.split(".").pop()) || cmpName(a, b);
    return cmpName(a, b);
  });
  return list;
}

function renderCrumbs() {
  const c = $("crumbs");
  c.innerHTML = "";
  const parts = cwd ? cwd.split("/") : [];
  const add = (label, path) => {
    const b = document.createElement("button");
    b.textContent = label;
    b.addEventListener("click", () => { cwd = path; selection.clear(); closePreview(); refreshFiles(); });
    if (c.children.length) c.insertAdjacentHTML("beforeend", icon("chev"));
    c.appendChild(b);
  };
  add(t("files.root"), "");
  parts.forEach((p, i) => add(p, parts.slice(0, i + 1).join("/")));
}

const pathOf = (name) => (cwd ? cwd + "/" + name : name);

function renderFiles() {
  renderCrumbs();
  const body = $("ft-body");
  body.innerHTML = "";
  const list = sortedEntries();
  $("ft-empty").hidden = list.length > 0;
  body.hidden = list.length === 0;
  if (STATUS.layout === "fat") $("ft-empty").querySelector("p").textContent = lang === "ru" ? $("ft-empty").querySelector("p").dataset.ru || "" : I18N.en["files.empty"];
  for (const e of list) {
    const row = document.createElement("div");
    const k = e.is_dir ? "folder" : kindOf(e.name);
    row.className = `ft-row ${e.is_dir ? "dir" : ""} ${selection.has(e.name) ? "sel" : ""}`;
    row.innerHTML = `<label class="cb"><input type="checkbox" ${selection.has(e.name) ? "checked" : ""}><i></i></label>
      <div class="ft-name k-${k}">${icon(k)}<span>${esc(e.name)}</span></div>
      <span class="c-size">${e.is_dir ? "" : fmtSize(e.size)}</span><span class="c-date">${esc(e.modified)}</span>`;
    row.querySelector("input").addEventListener("click", (ev) => { ev.stopPropagation(); toggleSel(e.name, ev.target.checked); });
    row.addEventListener("click", (ev) => {
      if (ev.target.closest(".cb")) return;
      if (isTouch()) return openEntry(e);
      if (ev.ctrlKey || ev.metaKey) toggleSel(e.name, !selection.has(e.name));
      else if (ev.shiftKey && lastClicked) {
        const names = list.map((x) => x.name);
        const [a, b] = [names.indexOf(lastClicked), names.indexOf(e.name)].sort((x, y) => x - y);
        selection = new Set(names.slice(a, b + 1));
        renderFiles();
      } else { selection = new Set([e.name]); renderFiles(); if (!e.is_dir && !$("preview").hidden) showPreview(e); }
      lastClicked = e.name;
    });
    row.addEventListener("dblclick", () => openEntry(e));
    body.appendChild(row);
  }
  updateSelUi(list);
}

function toggleSel(name, on) {
  on ? selection.add(name) : selection.delete(name);
  lastClicked = name;
  renderFiles();
}

function updateSelUi(list = sortedEntries()) {
  const n = selection.size;
  $("sel-info").textContent = n ? t("files.selected", n) : "";
  $("f-extract").disabled = n === 0;
  $("f-delete").disabled = n === 0;
  $("f-rename").disabled = n !== 1;
  const all = $("f-all");
  all.checked = n > 0 && n === list.length;
  all.indeterminate = n > 0 && n < list.length;
}

$("f-all").addEventListener("change", (e) => {
  selection = e.target.checked ? new Set(sortedEntries().map((x) => x.name)) : new Set();
  renderFiles();
});
$("f-search").addEventListener("input", renderFiles);
$("f-sort").addEventListener("change", renderFiles);

function openEntry(e) {
  if (e.is_dir) { cwd = pathOf(e.name); selection.clear(); closePreview(); refreshFiles(); }
  else showPreview(e);
}

let previewUrl = null;
function closePreview() {
  $("preview").hidden = true;
  $("pv-body").innerHTML = "";
  if (previewUrl) { URL.revokeObjectURL(previewUrl); previewUrl = null; }
}
$("pv-close").addEventListener("click", closePreview);

async function showPreview(e) {
  closePreview();
  $("preview").hidden = false;
  $("pv-name").textContent = e.name;
  const body = $("pv-body");
  const k = kindOf(e.name);
  $("pv-meta").innerHTML = `<span>${fmtSize(e.size)} · ${esc(e.modified)}</span><div class="row-btns"><button class="btn sm" id="pv-save">${icon("download")}${t(INFO.platform === "android" ? "files.save" : "files.extract")}</button></div>`;
  $("pv-save").addEventListener("click", () => extract([e.name]));
  if (!["image", "text", "media"].includes(k)) { body.innerHTML = `<div class="empty">${icon(k)}<p>${t("files.noPreview")}</p></div>`; return; }
  if (e.size > 8 * 1048576) { body.innerHTML = `<div class="empty">${icon(k)}<p>${t("files.tooBig")}</p></div>`; return; }
  body.innerHTML = `<div class="spinner"></div>`;
  try {
    const buf = await invoke("fs_read", { path: pathOf(e.name) });
    if ($("pv-name").textContent !== e.name) return;
    const ext = e.name.split(".").pop().toLowerCase();
    if (k === "text") {
      const pre = document.createElement("pre");
      pre.textContent = new TextDecoder().decode(buf).slice(0, 200000);
      body.innerHTML = ""; body.appendChild(pre);
    } else {
      previewUrl = URL.createObjectURL(new Blob([buf], { type: MIME[ext] || "application/octet-stream" }));
      const isAudio = ["mp3", "wav", "ogg", "flac", "m4a"].includes(ext);
      body.innerHTML = k === "image" ? `<img src="${previewUrl}">` : isAudio ? `<audio controls src="${previewUrl}"></audio>` : `<video controls src="${previewUrl}"></video>`;
    }
  } catch (err) {
    body.innerHTML = `<div class="empty">${icon("alert")}<p>${esc(errText(err))}</p></div>`;
  }
}

async function addSources(sources) {
  if (!sources?.length) return;
  const n = await call("fs_add", { dir: cwd, sources }, t("files.adding")).catch(() => null);
  if (n != null) toast(t("files.added", n));
  refreshFiles();
}

$("f-add").addEventListener("click", async () => {
  if (INFO.platform === "android") return $("f-input").click();
  addSources(await invoke("pick_files"));
});
$("f-input").addEventListener("change", async (e) => {
  const files = [...e.target.files];
  e.target.value = "";
  if (!files.length) return;
  busy(true, t("files.adding"));
  let n = 0;
  try {
    for (const f of files) {
      const data = Array.from(new Uint8Array(await f.arrayBuffer()));
      await invoke("fs_add_bytes", { dir: cwd, name: f.name, data });
      n++;
    }
    toast(t("files.added", n));
  } catch (err) { toast(errText(err), "err"); }
  busy(false);
  refreshFiles();
});
$("f-add-dir").addEventListener("click", async () => {
  const d = await invoke("pick_folder", { title: t("files.addDirTitle") });
  if (d) addSources([d]);
});
$("f-mkdir").addEventListener("click", async () => {
  const name = await promptModal(t("files.mkdirTitle"), t("files.mkdirPrompt"), lang === "ru" ? "Новая папка" : "New folder");
  if (!name) return;
  await call("fs_mkdir", { path: pathOf(name) }).catch(() => {});
  refreshFiles();
});
$("f-rename").addEventListener("click", async () => {
  const old = [...selection][0];
  const name = await promptModal(t("files.renameTitle"), t("files.renamePrompt"), old);
  if (!name || name === old) return;
  await call("fs_rename", { from: pathOf(old), to: pathOf(name) }).catch(() => {});
  selection = new Set([name]);
  refreshFiles();
});
$("f-delete").addEventListener("click", async () => {
  const names = [...selection];
  const what = names.length === 1 ? `«${names[0]}»` : t("files.items", names.length);
  if (!(await confirmModal(t("files.deleteTitle"), t("files.deleteConfirm", what), t("common.delete"), true))) return;
  await call("fs_remove", { paths: names.map(pathOf) }, "…").catch(() => {});
  selection.clear();
  closePreview();
  refreshFiles();
});
$("f-extract").addEventListener("click", () => extract([...selection]));

async function extract(names) {
  if (INFO.platform === "android") {
    for (const n of names) {
      const e = entries.find((x) => x.name === n);
      if (!e || e.is_dir) continue;
      const dest = await invoke("pick_save", { title: t("files.save"), name: n });
      if (!dest) return;
      await call("fs_export", { path: pathOf(n), dest }, t("files.extracting")).then(() => toast(t("files.exported"))).catch(() => {});
    }
    return;
  }
  const dir = await invoke("pick_folder", { title: t("files.chooseDir") });
  if (!dir) return;
  const n = await call("fs_extract", { paths: names.map(pathOf), destDir: dir }, t("files.extracting")).catch(() => null);
  if (n != null) { toast(t("files.extracted", n)); invoke("open_path", { path: dir }); }
}

$("vb-lock").addEventListener("click", async () => {
  await invoke("lock_vault");
  closePreview();
  entries = []; selection.clear(); cwd = "";
  refreshFiles();
});
$("vb-mount").addEventListener("click", async () => {
  const r = (S.recent || []).find((x) => x.vault === STATUS.vault_path) || { kind: "file", vault: STATUS.vault_path, header: STATUS.header_path, keyfile: STATUS.keyfile_path };
  openUnlock(r, "drive");
});
// Свойства открытого хранилища: имя, сведения, размер, пароль, копия заголовка.
$("vb-props").addEventListener("click", () => {
  const st = STATUS;
  const flash = st.vault_path.startsWith("\\\\.\\") || st.vault_path === "auto";
  const inList = (S.recent || []).some((r) => r.vault === st.vault_path);
  const used = Math.max(0, st.total_bytes - st.free_bytes);
  const MiB = 1024 * 1024;
  const curMb = Math.round(st.container_bytes / MiB);
  const minMb = Math.max(16, Math.ceil((used * 1.05) / MiB) + 8);
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `
    <div class="field"><label>${t("vprops.name")}</label><input class="inp" id="vp-name" maxlength="40" value="${esc(vaultName(st.vault_path))}" ${inList ? "" : "disabled"}></div>
    <table class="info">
      <tr><th>${t("vprops.container")}</th><td><code>${esc(shownPath(st.vault_path))}</code></td></tr>
      <tr><th>${t("vprops.header")}</th><td><code>${esc(shownPath(st.header_path))}</code></td></tr>
      <tr><th>${t("vprops.size")}</th><td>${fmtSize(st.container_bytes)}</td></tr>
      <tr><th>${t("vprops.used")}</th><td>${t("progress.of", fmtSize(used), fmtSize(st.total_bytes))}</td></tr>
    </table>
    ${flash ? `<p class="hint">${t("vprops.flashFixed")}</p>` : `
    <div class="section-title">${t("vprops.resize")}</div>
    <div class="two">
      <div class="field"><label>${t("vprops.newSize")}<small>${t("vprops.min", minMb)}</small></label>
        <input class="inp" id="vp-size" type="number" min="${minMb}" step="64" value="${curMb}"></div>
      ${fieldPw("vp-pw", t("open.password"))}
    </div>
    <p class="hint" style="margin-top:6px">${t("vprops.resize.d")}</p>
    <div class="actions"><button class="btn sm primary" id="vp-resize" type="button">${t("vprops.resizeBtn")}</button></div>`}
    <div class="section-title">${t("vprops.keys")}</div>
    <div class="actions">
      <button class="btn sm" id="vp-chpw" type="button">${t("chpw.title")}</button>
      <button class="btn sm" id="vp-backup" type="button">${t("backup.title")}</button>
    </div>`;
  const md = openModal({
    title: t("vprops.title"), body, wide: true,
    buttons: [{ label: t("common.close"), cls: "ghost" }, {
      label: t("common.save"), cls: "primary", onClick: async () => {
        const name = $("vp-name").value.trim();
        if (!inList || !name || name === vaultName(st.vault_path)) return true;
        const s = await call("rename_vault", { vault: st.vault_path, name }).catch(() => null);
        if (!s) return false;
        S = s; refreshFiles(); renderVaults();
        return true;
      },
    }],
  });
  bindForm(md.body, {});
  md.body.querySelector("#vp-chpw").addEventListener("click", () => { modalClose && modalClose(); $("btn-chpw").click(); });
  md.body.querySelector("#vp-backup").addEventListener("click", () => { modalClose && modalClose(); $("btn-backup").click(); });
  md.body.querySelector("#vp-resize")?.addEventListener("click", async () => {
    const mb = Math.floor(Number($("vp-size").value));
    if (!mb || mb < minMb) { toast(t("vprops.tooSmall", minMb), "err"); return; }
    if (mb === curMb) { toast(t("vprops.same")); return; }
    if (!$("vp-pw").value) { toast(t("vprops.needPw"), "err"); $("vp-pw").focus(); return; }
    const pw = $("vp-pw").value;
    modalClose && modalClose();
    const r = await call("resize_vault", { password: pw, sizeMb: mb }, t("vprops.resizing")).catch(() => null);
    if (r) { STATUS = r; toast(t("vprops.resized", fmtSize(r.container_bytes))); }
    refreshFiles();
  });
});

$("legacy-migrate").addEventListener("click", async () => {
  const n = await call("migrate_vault", {}, t("files.migrating")).catch(() => null);
  if (n != null) toast(t("files.migrated", n));
  refreshFiles();
});

// Перетаскивание файлов из Проводника (Tauri отдаёт пути).
listen("tauri://drag-enter", () => { if (currentView === "files" && STATUS.open && STATUS.layout === "fat") $("drop-overlay").hidden = false; });
listen("tauri://drag-leave", () => { $("drop-overlay").hidden = true; });
listen("tauri://drag-drop", (e) => {
  $("drop-overlay").hidden = true;
  if (currentView === "files" && STATUS.open && STATUS.layout === "fat") addSources(e.payload?.paths || []);
});

// Горячие клавиши файлового менеджера
document.addEventListener("keydown", (e) => {
  if (currentView !== "files" || !STATUS.open || modalClose || e.target.matches("input, textarea, select")) return;
  if (e.key === "Delete" && selection.size) $("f-delete").click();
  else if (e.key === "F2" && selection.size === 1) $("f-rename").click();
  else if (e.key === "Backspace" && cwd) { cwd = cwd.split("/").slice(0, -1).join("/"); selection.clear(); refreshFiles(); }
  else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") { e.preventDefault(); selection = new Set(sortedEntries().map((x) => x.name)); renderFiles(); }
  else if (e.key === "Enter" && selection.size === 1) { const en = entries.find((x) => x.name === [...selection][0]); en && openEntry(en); }
});

// ─── Диски ──────────────────────────────────────────────────────────────────────

async function refreshDrives() {
  if (INFO?.platform !== "windows") return;
  MOUNTS = await invoke("list_mounts").catch(() => []);
  const badge = $("nav-drives-count");
  badge.hidden = MOUNTS.length === 0;
  badge.textContent = MOUNTS.length;
  if (currentView !== "drives") return;
  $("wnbd-banner").hidden = INFO.wnbd_installed;
  const list = $("drive-list");
  list.innerHTML = "";
  $("drive-empty").hidden = MOUNTS.length > 0;
  $("dr-unmount-all").disabled = MOUNTS.length === 0;
  for (const m of MOUNTS) {
    const c = document.createElement("div");
    c.className = "drive-card";
    const name = (S.recent || []).find((r) => r.vault.toLowerCase() === m.device.toLowerCase())?.name || vaultName(m.device);
    c.innerHTML = `<div class="dc-top"><div class="dc-letter ${m.alive ? "" : "dead"}">${esc(m.letter)}:</div>
      <div class="dc-main"><b>${esc(name)}</b><small>${esc(m.device)}</small>
      <small>${t("drives.since", fmtTime(m.since))}${m.read_only ? " · " + t("drives.ro") : ""}${m.alive ? "" : " · " + t("drives.stale")}</small></div></div>
      <div class="dc-actions"></div>`;
    const a = c.querySelector(".dc-actions");
    const b = (label, cls, ic, fn) => { const x = document.createElement("button"); x.className = `btn sm ${cls}`; x.innerHTML = `${icon(ic)}<span>${esc(label)}</span>`; x.addEventListener("click", fn); a.appendChild(x); };
    if (m.alive) b(t("drives.open"), "", "open", () => invoke("open_path", { path: m.letter + ":\\" }));
    b(t("drives.unmount"), "primary", "x", () => unmountDrive(m.letter, false));
    b(t("drives.force"), "danger-ghost", "flame", () => unmountDrive(m.letter, true));
    list.appendChild(c);
  }
}

async function unmountDrive(letter, hard) {
  const ok = await call("unmount_drive", { drive: letter + ":", hard }, t("drives.unmounting")).then(() => true).catch(() => false);
  if (ok) toast(t("drives.unmounted", letter + ":"));
  await refreshDrives();
  if (currentView === "vaults") renderVaults();
}

$("dr-refresh").addEventListener("click", refreshDrives);
$("dr-unmount-all").addEventListener("click", async () => {
  const ok = await call("lock_all", {}, t("drives.unmounting")).then(() => true).catch(() => false);
  if (ok) toast(t("drives.allUnmounted"));
  await refreshStatus();
  refreshDrives();
});

// ─── Настройки ──────────────────────────────────────────────────────────────────

let saveTimer = null;
async function saveSettings(silent = true) {
  try {
    S = await invoke("save_settings", { settings: S });
    applySettings();
    if (!silent) toast(t("settings.saved"));
  } catch (e) { toast(errText(e), "err"); }
}

function applyTheme() {
  const dark = S.theme === "dark" || (S.theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}
window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => S && applyTheme());

function applySettings() {
  const langChanged = lang !== S.language;
  lang = S.language === "en" ? "en" : "ru";
  applyTheme();
  if (langChanged) applyI18n();
  $("hotkey-hint").textContent = INFO.platform !== "android" && S.panic_hotkey ? t("hotkey.hint", S.panic_hotkey) : "";
  $("panic-btn").title = S.panic_mode === "burn" ? t("panic.burnText") : t("panic.lockText");
}

async function renderSettings() {
  document.querySelectorAll("[data-set]").forEach((el) => {
    const k = el.dataset.set;
    if (el.classList.contains("seg")) el.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.value === S[k]));
    else if (el.type === "checkbox") el.checked = !!S[k];
    else if (el.id !== "set-letter") el.value = String(S[k]);
  });
  if (INFO.platform === "windows") {
    const ls = await invoke("free_letters");
    const cur = S.default_drive;
    const opts = [`<option value="">${lang === "ru" ? "Первая свободная" : "First free"}</option>`, ...[...new Set([cur, ...ls].filter(Boolean))].map((l) => `<option value="${l}">${l}</option>`)];
    $("set-letter").innerHTML = opts.join("");
    $("set-letter").value = cur;
  }
  $("hk-input").value = S.panic_hotkey || t("hotkey.off");
  const dl = S.deadman_days > 0 ? (Math.max(S.last_checkin, 1) + S.deadman_days * 86400) : 0;
  $("deadman-note").hidden = !dl;
  if (dl) $("deadman-note").textContent = t("deadman.note", fmtTime(dl));
  const duress = !!S.duress_hash;
  $("duress-state").textContent = duress ? t("duress.on") : t("duress.off");
  $("btn-duress").textContent = duress ? t("duress.remove") : t("duress.set");
  const burn = S.panic_mode === "burn";
  $("pmode-note").textContent = burn ? t("pmode.burnNote") : "";
  $("pmode-note").hidden = !burn;
  $("pmode-note").classList.toggle("burn", burn);
  renderLicense();
}

$("btn-duress").addEventListener("click", async () => {
  if (S.duress_hash) {
    if (!(await confirmModal(t("duress.title"), t("duress.removeQ"), t("duress.remove")))) return;
    S = await call("set_duress_password", { password: "" }).catch(() => S);
    renderSettings();
    return;
  }
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `<p class="sub">${esc(t("duress.explain"))}</p>${fieldPw("du-pw", t("duress.pw"))}${fieldPw("du-pw2", t("create.pw2"))}`;
  const md = openModal({
    title: t("duress.title"), body,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, {
      label: t("duress.set"), cls: "danger", onClick: async () => {
        const pw = $("du-pw").value;
        if ([...pw].length < 4) { toast(t("duress.short"), "err"); return false; }
        if (pw !== $("du-pw2").value) { toast(t("create.mismatch"), "err"); return false; }
        const s = await call("set_duress_password", { password: pw }, t("duress.busy")).catch(() => null);
        if (!s) return false;
        S = s; renderSettings(); toast(t("duress.done"));
        return true;
      },
    }],
  });
  bindForm(md.body, {});
});
listen("deadman-fired", () => { refreshStatus().then(() => { renderVaults(); refreshFiles(); }); });

document.querySelectorAll("[data-set]").forEach((el) => {
  const k = el.dataset.set;
  if (el.classList.contains("seg")) {
    el.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { S[k] = b.value; saveSettings().then(renderSettings); }));
  } else {
    el.addEventListener("change", () => {
      S[k] = el.type === "checkbox" ? el.checked : el.dataset.num !== undefined ? parseInt(el.value, 10) : el.value;
      saveSettings().then(renderSettings);
    });
  }
});

// Запись горячей клавиши
let hkRecording = false;
const hk = $("hk-input");
hk.addEventListener("click", () => { hkRecording = true; hk.classList.add("rec"); hk.value = t("hotkey.press"); });
hk.addEventListener("blur", () => { if (hkRecording) { hkRecording = false; hk.classList.remove("rec"); hk.value = S.panic_hotkey || t("hotkey.off"); } });
hk.addEventListener("keydown", (e) => {
  if (!hkRecording) return;
  e.preventDefault();
  if (e.key === "Escape") return hk.blur();
  let key = null;
  if (/^Key[A-Z]$/.test(e.code)) key = e.code.slice(3);
  else if (/^Digit\d$/.test(e.code)) key = e.code.slice(5);
  else if (/^F\d{1,2}$/.test(e.code)) key = e.code;
  else if (["Pause", "ScrollLock", "Insert", "Home", "End", "PageUp", "PageDown", "Delete", "Backspace", "Space"].includes(e.code)) key = e.code;
  if (!key) return;
  const mods = [e.ctrlKey && "Ctrl", e.altKey && "Alt", e.shiftKey && "Shift", e.metaKey && "Super"].filter(Boolean);
  if (!mods.length && !/^F\d/.test(key) && key !== "Pause") return;
  S.panic_hotkey = [...mods, key].join("+");
  hkRecording = false;
  hk.classList.remove("rec");
  hk.blur();
  saveSettings(false).then(renderSettings);
});
$("hk-clear").addEventListener("click", () => { S.panic_hotkey = ""; saveSettings().then(renderSettings); });

$("btn-clear-recent").addEventListener("click", async () => { S.recent = []; await saveSettings(); toast(t("recent.cleared")); });

$("btn-keyfile").addEventListener("click", async () => {
  const dest = await invoke("pick_save", { title: t("keyfile.title"), name: "panicvault.key" });
  if (!dest) return;
  await call("create_keyfile", { dest }).then(() => toast(t("keyfile.done"))).catch(() => {});
});

$("btn-backup").addEventListener("click", async () => {
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = fieldPick("bk-src", t("backup.src"), { value: STATUS.open ? STATUS.header_path : S.recent?.[0]?.header || "" });
  const md = openModal({
    title: t("backup.title"), body,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, {
      label: t("common.save"), cls: "primary", onClick: async () => {
        const src = $("bk-src").value;
        const dest = await invoke("pick_save", { title: t("backup.title"), name: (baseName(src) || "header.pvh").replace(/\.pvh$/i, "") + "-backup.pvh" });
        if (!dest) return false;
        return call("backup_header", { headerPath: src, dest }).then(() => { toast(t("backup.done")); }).catch(() => false);
      },
    }],
  });
  bindForm(md.body, { "bk-src": pickOpen(t("backup.src")) });
});

$("btn-chpw").addEventListener("click", () => {
  const body = document.createElement("div");
  body.style.display = "contents";
  body.innerHTML = `${fieldPick("cp-header", t("chpw.header"), { value: STATUS.open ? STATUS.header_path : S.recent?.[0]?.header || "" })}
    <div class="two">${fieldPw("cp-old", t("chpw.old"))}${fieldPick("cp-oldkey", t("chpw.oldKey"), { optional: true, value: STATUS.open ? STATUS.keyfile_path : "" })}</div>
    <div class="two">${fieldPw("cp-new", t("chpw.new"), true)}${fieldPw("cp-new2", t("chpw.new2"))}</div>
    ${fieldPick("cp-newkey", t("chpw.newKey"), { optional: true })}`;
  const md = openModal({
    title: t("chpw.title"), body, wide: true,
    buttons: [{ label: t("common.cancel"), cls: "ghost" }, {
      label: t("chpw.btn"), cls: "primary", onClick: async () => {
        const np = $("cp-new").value;
        if ([...np].length < 8) { toast(t("create.weak"), "err"); return false; }
        if (np !== $("cp-new2").value) { toast(t("create.mismatch"), "err"); return false; }
        return call("change_password", {
          headerPath: $("cp-header").value, oldPassword: $("cp-old").value, oldKeyfile: $("cp-oldkey").value,
          newPassword: np, newKeyfile: $("cp-newkey").value,
        }, t("chpw.busy")).then(() => { toast(t("chpw.done")); }).catch(() => false);
      },
    }],
  });
  bindForm(md.body, { "cp-header": pickOpen(t("chpw.header")), "cp-oldkey": pickOpen(t("chpw.oldKey")), "cp-newkey": pickOpen(t("chpw.newKey")) });
});

// ─── Лицензия ───────────────────────────────────────────────────────────────────

let LIC = null;
async function renderLicense() {
  LIC = await invoke("license_status").catch(() => null);
  if (!LIC) return;
  const chip = $("lic-chip");
  chip.hidden = LIC.state === "licensed";
  chip.classList.toggle("bad", LIC.state === "expired");
  if (LIC.state === "trial") {
    $("lic-state").textContent = t("lic.trial");
    $("lic-detail").textContent = t("lic.trialLeft", LIC.days_left, LIC.hours_left % 24);
    chip.textContent = t("lic.chipTrial", LIC.days_left);
  } else if (LIC.state === "licensed") {
    $("lic-state").textContent = t("lic.licensed");
    $("lic-detail").textContent = t("lic.licensedTo", LIC.licensee, LIC.edition);
  } else {
    $("lic-state").textContent = t("lic.expired");
    $("lic-detail").textContent = errText(LIC.reason || "");
    chip.textContent = t("lic.chipExpired");
  }
  $("lic-deactivate").hidden = LIC.state !== "licensed";
  if (!$("lic-machine").textContent) $("lic-machine").textContent = await invoke("license_machine_id").catch(() => "");
}
$("lic-chip").addEventListener("click", () => { showView("settings"); setTimeout(() => $("lic-key").scrollIntoView({ behavior: "smooth", block: "center" }), 50); });
$("lic-copy").addEventListener("click", async () => { await navigator.clipboard.writeText($("lic-machine").textContent); toast(t("lic.copied")); });
$("lic-activate").addEventListener("click", async () => {
  const key = $("lic-key").value.trim();
  if (!key) return;
  await call("license_activate", { key }).then(() => { $("lic-key").value = ""; toast(t("lic.activated")); }).catch(() => {});
  renderLicense();
});
$("lic-deactivate").addEventListener("click", async () => { await call("license_deactivate").catch(() => {}); renderLicense(); });

// ─── О программе ────────────────────────────────────────────────────────────────

function kdfLabel(v) {
  const o = document.querySelector(`select[data-set="kdf"] option[value="${v}"]`);
  return o ? o.textContent : v;
}

function renderAbout() {
  $("ab-version").textContent = INFO.version;
  $("ab-platform").textContent = { windows: "Windows", android: "Android" }[INFO.platform] || INFO.platform;
  $("ab-dir").textContent = INFO.data_dir;
  $("ab-kdf").textContent = kdfLabel(S.kdf);
  const yes = lang === "ru" ? "установлен" : "installed", no = lang === "ru" ? "не найден" : "not found";
  $("ab-wnbd").textContent = INFO.wnbd_installed ? yes : no;
  $("ab-helper").textContent = INFO.helper_installed ? yes : (lang === "ru" ? "нет — будет запрос UAC" : "no — UAC prompt will be shown");
  if (LIC) $("ab-license").textContent = LIC.state === "licensed" ? `${t("lic.licensed")} · ${LIC.licensee}` : LIC.state === "trial" ? `${t("lic.trial")} · ${t("lic.trialLeft", LIC.days_left, LIC.hours_left % 24)}` : t("lic.expired");
}
$("ab-open-dir").addEventListener("click", () => invoke("open_path", { path: INFO.data_dir }));

// ─── Паника ─────────────────────────────────────────────────────────────────────

function panicFlash(text) {
  $("panic-flash").hidden = false;
  $("panic-flash-text").textContent = text || "";
}
$("panic-flash").addEventListener("click", () => { $("panic-flash").hidden = true; });

function afterPanic(rep) {
  modalClose && modalClose();
  closePreview();
  entries = []; selection.clear(); cwd = "";
  STATUS = { open: false };
  panicFlash(t("panic.report", rep?.unmounted ?? 0, rep?.burned_headers?.length ?? 0) + "\n" + t("panic.tap"));
  invoke("get_settings").then((s) => { S = s; refreshFiles(); refreshDrives(); renderVaults(); });
}

async function doPanic() {
  const burn = S.panic_mode === "burn";
  panicFlash("");
  try {
    const rep = await invoke("panic", { burn });
    afterPanic(rep);
  } catch (e) { $("panic-flash").hidden = true; toast(errText(e), "err"); }
}

$("panic-btn").addEventListener("click", async () => {
  if (!S.confirm_panic) return doPanic();
  const burn = S.panic_mode === "burn";
  if (await confirmModal(t("panic.title"), burn ? t("panic.burnText") : t("panic.lockText"), t("panic.go"), true)) doPanic();
});

listen("progress", (e) => showProgress(e.payload));

// Окно не закрывается, пока идёт долгая операция: бэкенд отменяет закрытие и спрашивает нас.
listen("close-blocked", (e) => {
  const p = e.payload || {};
  $("busy").hidden = false;
  $("close-ask-title").textContent = t("close.title");
  $("close-ask-text").textContent = t("close.text", p.stage ? t("progress." + p.stage) : t("close.op"));
  $("close-wait").textContent = t("close.wait");
  $("close-force").textContent = t("close.force");
  $("close-ask").hidden = false;
});
$("close-wait").addEventListener("click", () => { $("close-ask").hidden = true; });
$("close-force").addEventListener("click", () => invoke("force_close"));
listen("panic-started", () => { modalClose && modalClose(); panicFlash(""); });
listen("panic-done", (e) => afterPanic(e.payload));

// ─── Автоблокировка ─────────────────────────────────────────────────────────────

let lastActivity = Date.now();
["mousemove", "mousedown", "keydown", "touchstart", "wheel"].forEach((ev) => document.addEventListener(ev, () => (lastActivity = Date.now()), { passive: true }));

setInterval(async () => {
  if (!S || !S.auto_lock_minutes) return;
  if (!STATUS.open && MOUNTS.length === 0) return;
  if (Date.now() - lastActivity < S.auto_lock_minutes * 60000) return;
  lastActivity = Date.now();
  await invoke("lock_all").catch(() => {});
  modalClose && modalClose();
  closePreview();
  await refreshFiles();
  await refreshDrives();
  toast(t("autolock.done"));
}, 15000);

document.addEventListener("visibilitychange", async () => {
  if (document.hidden && S?.lock_on_minimize && STATUS.open) {
    await invoke("lock_vault").catch(() => {});
    closePreview();
    refreshFiles();
  }
});

// Фоновое обновление списка дисков (буквы могут исчезнуть при отключении флешки).
setInterval(() => { if (INFO?.platform === "windows") refreshDrives(); }, 5000);

// ─── Первый запуск ──────────────────────────────────────────────────────────────

async function showOnboarding() {
  const ob = $("onboard");
  ob.hidden = false;
  const step = (n) => { $("ob-1").hidden = n !== 1; $("ob-2").hidden = n !== 2; if (n === 2) obLicense(); };
  const segSync = () => {
    $("ob-lang").querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.value === S.language));
    $("ob-theme").querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.value === S.theme));
  };
  const set = async (k, v) => { S[k] = v; await saveSettings(); segSync(); if (!$("ob-2").hidden) obLicense(); };
  $("ob-lang").querySelectorAll("button").forEach((b) => (b.onclick = () => set("language", b.value)));
  $("ob-theme").querySelectorAll("button").forEach((b) => (b.onclick = () => set("theme", b.value)));
  $("ob-next").onclick = () => step(2);
  $("ob-back").onclick = () => step(1);
  const finish = async () => { S.onboarded = true; await saveSettings(); ob.hidden = true; renderLicense(); renderVaults(); };
  $("ob-skip").onclick = finish;
  $("ob-copy").onclick = async () => { await navigator.clipboard.writeText($("ob-machine").value); toast(t("lic.copied")); };
  $("ob-activate").onclick = async () => {
    const key = $("ob-key").value.trim();
    if (!key) return $("ob-key").focus();
    const ok = await call("license_activate", { key }).then(() => true).catch(() => false);
    if (ok) { $("ob-key").value = ""; toast(t("lic.activated")); finish(); }
  };
  segSync();
  step(1);
}

async function obLicense() {
  const st = await invoke("license_status").catch(() => null);
  $("ob-machine").value = await invoke("license_machine_id").catch(() => "");
  if (!st) return;
  $("ob-lic-state").textContent = st.state === "trial" ? t("ob.trial", st.days_left, st.hours_left % 24)
    : st.state === "licensed" ? t("ob.licensed", st.licensee) : t("ob.expired");
  $("ob-skip").textContent = st.state === "licensed" ? t("common.ok") : (lang === "ru" ? "Без ключа" : "Without a key");
}

// ─── Запуск ─────────────────────────────────────────────────────────────────────

(async function init() {
  [INFO, S] = await Promise.all([invoke("app_info"), invoke("get_settings")]);
  document.body.classList.add("p-" + INFO.platform);
  lang = S.language === "en" ? "en" : "ru";
  applyI18n();
  applySettings();
  await refreshStatus();
  await refreshDrives();
  renderLicense();
  renderVaults();
  if (!S.onboarded) showOnboarding();
})();
