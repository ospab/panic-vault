const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);

window.togglePassword = function(btn) {
    const input = btn.previousElementSibling;
    const eyeOn = btn.querySelector('.eye-on');
    const eyeOff = btn.querySelector('.eye-off');
    
    if (input.type === 'password') {
        input.type = 'text';
        eyeOn.classList.add('hidden');
        eyeOff.classList.remove('hidden');
    } else {
        input.type = 'password';
        eyeOn.classList.remove('hidden');
        eyeOff.classList.add('hidden');
    }
};

function onEnter(id, callback) {
    const el = $(id);
    if (el) {
        el.addEventListener("keydown", (e) => {
            if (e.key === "Enter") callback(e);
        });
    }
}

// Map enter keys for progression
document.addEventListener("DOMContentLoaded", () => {
    onEnter("c_vault", () => $("btn-next-c-header")?.click());
    onEnter("c_header", () => $("btn-next-c-pw")?.click());
    onEnter("c_pw", () => $("btn_create")?.click());
    
    onEnter("o_vault", () => $("btn-next-o-header")?.click());
    onEnter("o_header", () => $("btn-next-o-pw")?.click());
    onEnter("o_pw", () => $("btn_open")?.click());
    
    onEnter("modal-input", () => $("modal-ok")?.click());
    
    onEnter("set_old_pw", () => $("set_new_pw")?.focus());
    onEnter("set_new_pw", () => $("btn_settings_save")?.click());
});

function driveOf(p) {
    const m = /^([A-Za-z]):/.exec(p || "");
    return m ? m[1].toUpperCase() : null;
}

function formatSize(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
}

function escapeHtml(s) {
    return s.replace(/[&<>"']/g, (c) =>
        ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
    );
}

function showToast(message, type = "info") {
    const container = $("toast-container");
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.classList.add("hiding");
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

function showLoading() {
    $("loading-overlay").classList.remove("hidden");
}

function hideLoading() {
    $("loading-overlay").classList.add("hidden");
}

function showModal(title, body, okText = "OK", showCancel = false) {
    return new Promise((resolve) => {
        $("modal-title").textContent = title;
        $("modal-body").textContent = body;
        $("modal-ok").textContent = okText;
        
        if (showCancel) {
            $("modal-cancel").classList.remove("hidden");
        } else {
            $("modal-cancel").classList.add("hidden");
        }
        
        $("modal-input-container").classList.add("hidden");
        $("modal-overlay").classList.remove("hidden");
        
        const cleanup = () => {
            $("modal-ok").removeEventListener("click", onOk);
            $("modal-cancel").removeEventListener("click", onCancel);
            $("modal-overlay").classList.add("hidden");
        };
        
        const onOk = () => { cleanup(); resolve(true); };
        const onCancel = () => { cleanup(); resolve(false); };
        
        $("modal-ok").addEventListener("click", onOk);
        $("modal-cancel").addEventListener("click", onCancel);
    });
}

function showPromptModal(title, body) {
    return new Promise((resolve) => {
        $("modal-title").textContent = title;
        $("modal-body").textContent = body;
        $("modal-ok").textContent = "Confirm";
        $("modal-cancel").textContent = "Cancel";
        
        $("modal-cancel").classList.remove("hidden");
        $("modal-input-container").classList.remove("hidden");
        $("modal-input").value = "";
        $("modal-overlay").classList.remove("hidden");
        
        $("modal-input").focus();

        const cleanup = () => {
            $("modal-ok").removeEventListener("click", onOk);
            $("modal-cancel").removeEventListener("click", onCancel);
            $("modal-overlay").classList.add("hidden");
            $("modal-input-container").classList.add("hidden");
        };
        
        const onOk = () => {
            cleanup();
            resolve($("modal-input").value);
        };
        
        const onCancel = () => {
            cleanup();
            resolve(null);
        };
        
        $("modal-ok").addEventListener("click", onOk);
        $("modal-cancel").addEventListener("click", onCancel);
    });
}

function showStep(stepId) {
    document.querySelectorAll(".step").forEach(s => s.classList.add("hidden"));
    document.querySelectorAll(".view").forEach(v => v.classList.add("hidden"));
    
    if (stepId.startsWith("view-")) {
        $(stepId).classList.remove("hidden");
        $("flow-container").classList.add("hidden");
    } else {
        $("flow-container").classList.remove("hidden");
        $(stepId).classList.remove("hidden");
    }
}

document.querySelectorAll("[data-back]").forEach(btn => {
    btn.addEventListener("click", () => {
        showStep(btn.dataset.back);
    });
});

// --- License (backed by pv-license: offline Ed25519 verification) ---

async function refreshLicense() {
    try {
        const st = await invoke("license_status");
        const el = $("trial-status");
        if (st.state === "licensed") {
            el.textContent = `Licensed to ${st.licensee} (${st.edition})`;
        } else if (st.state === "trial") {
            el.textContent = `Trial: ${st.days_left}d ${st.hours_left}h left`;
        } else {
            el.textContent = st.reason;
        }
        $("machine-id").textContent = await invoke("license_machine_id");
        return st;
    } catch (e) {
        $("trial-status").textContent = String(e);
        return null;
    }
}

$("btn-continue-trial").addEventListener("click", () => showStep("step-action-select"));
$("btn-activate").addEventListener("click", async () => {
    const key = $("license-key").value.trim();
    if (!key) return showToast("Enter a license key", "err");
    try {
        const st = await invoke("license_activate", { key });
        $("license-key").value = "";
        showToast(`Activated: ${st.licensee}`, "ok");
        await refreshLicense();
        showStep("step-action-select");
    } catch (e) {
        showToast(String(e), "err");
    }
});

$("card-open").addEventListener("click", () => showStep("step-open-mode"));
$("card-create").addEventListener("click", () => showStep("step-create-mode"));

// --- Open flow: file container vs flash drive ---
let openRawMode = false;
let openDevice = null;

$("card-open-file").addEventListener("click", () => {
    openRawMode = false;
    showStep("step-open-vault");
});
$("card-open-raw").addEventListener("click", () => {
    openRawMode = true;
    showStep("step-open-raw-drive");
    refreshOpenDrives();
});

async function refreshOpenDrives() {
    const select = $("o_raw_drive");
    select.innerHTML = '<option value="">Loading…</option>';
    try {
        const drives = await invoke("list_usb_drives");
        select.innerHTML = "";
        if (!drives.length) {
            select.innerHTML = '<option value="">No drives found</option>';
            return;
        }
        drives.forEach((d) => {
            const opt = document.createElement("option");
            opt.value = d.path;
            opt.textContent = `${d.label} · ${d.fs_type}`;
            select.appendChild(opt);
        });
        // Автовыбор: первый съёмный (USB) диск — пользователю остаётся подтвердить.
        const removable = drives.find((d) => d.is_removable);
        select.value = (removable || drives[0]).path;
    } catch (e) {
        select.innerHTML = '<option value="">Error loading drives</option>';
        showToast(String(e), "err");
    }
}

$("btn_refresh_open_drives")?.addEventListener("click", refreshOpenDrives);

$("btn-next-open-raw-header").addEventListener("click", () => {
    openDevice = $("o_raw_drive").value;
    if (!openDevice) return showToast("Select a drive first", "err");
    showStep("step-open-header");
});

let isRawMode = false;
let rawDrives = [];
let selectedRawDrive = null;

$("card-mode-file").addEventListener("click", () => {
    isRawMode = false;
    showStep("step-create-vault");
});

$("card-mode-raw").addEventListener("click", () => {
    isRawMode = true;
    showStep("step-create-raw-drive");
    refreshDrives();
});

async function refreshDrives() {
    const select = $("c_raw_drive");
    select.innerHTML = '<option value="">Loading drives...</option>';
    try {
        rawDrives = await invoke("list_usb_drives");
        select.innerHTML = '<option value="">-- Select USB Drive --</option>';
        rawDrives.forEach(d => {
            const opt = document.createElement("option");
            opt.value = d.path;
            opt.textContent = `${d.label} [${d.fs_type}]`;
            select.appendChild(opt);
        });
    } catch (e) {
        select.innerHTML = '<option value="">Error loading drives</option>';
        showToast("Error loading drives: " + e, "err");
    }
}

$("btn_refresh_drives")?.addEventListener("click", refreshDrives);

$("c_raw_drive")?.addEventListener("change", (e) => {
    const warn = $("c_raw_warn");
    const drv = rawDrives.find(d => d.path === e.target.value);
    if (drv && drv.fs_type !== "RAW" && drv.fs_type !== "unknown") {
        $("c_raw_fs").textContent = drv.fs_type;
        warn.classList.remove("hidden");
    } else {
        warn.classList.add("hidden");
    }
});

$("btn-next-raw-header")?.addEventListener("click", async () => {
    const val = $("c_raw_drive").value;
    if (!val) return showToast("Select a drive first", "err");
    
    const drv = rawDrives.find(d => d.path === val);
    if (drv && drv.fs_type !== "RAW" && drv.fs_type !== "unknown") {
        const confirmed = await showModal(
            "Format Warning",
            `Drive ${drv.label} is formatted as ${drv.fs_type}. Overwriting it will DESTROY the filesystem and ALL data on it. Continue?`,
            "Destroy & Continue",
            true
        );
        if (!confirmed) return;
    }
    
    selectedRawDrive = val;
    $("c_vault").value = val; // Set the UI field so checkSameDrive works, though device paths like \\.\PhysicalDrive won't have a drive letter
    showStep("step-create-header");
});

$("btn-next-o-header").addEventListener("click", () => {
    if (!$("o_vault").value) return showToast("Select a vault file first", "err");
    showStep("step-open-header");
});
$("btn-next-o-pw").addEventListener("click", () => {
    if (!$("o_header").value) return showToast("Select a header file first", "err");
    showStep("step-open-pw");
});

$("btn-next-c-header").addEventListener("click", () => {
    if (!$("c_vault").value) return showToast("Select a destination for vault", "err");
    showStep("step-create-header");
});
$("btn-next-c-pw").addEventListener("click", () => {
    if (!$("c_header").value) return showToast("Select a destination for header", "err");
    const sizeField = $("size-field-container");
    if (sizeField) sizeField.classList.toggle("hidden", isRawMode);
    showStep("step-create-pw");
});

function checkSameDrive() {
    const v = driveOf($("c_vault").value);
    const h = driveOf($("c_header").value);
    const warn = $("c_warn");
    if (v && h && v === h) {
        warn.classList.remove("hidden");
    } else {
        warn.classList.add("hidden");
    }
}
$("c_vault").addEventListener("input", checkSameDrive);
$("c_header").addEventListener("input", checkSameDrive);

$("c_pw").addEventListener("input", (e) => {
    const pw = e.target.value;
    const bar = $("password-strength-bar");
    if (!pw) {
        bar.style.width = "0%";
        bar.style.backgroundColor = "transparent";
        return;
    }
    let score = 0;
    if (pw.length > 5) score++;
    if (pw.length > 9) score++;
    if (/[A-Z]/.test(pw)) score++;
    if (/[0-9]/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;

    let pct = "20%";
    let color = "var(--danger-color)";
    if (score === 2) { pct = "40%"; color = "#fb8c00"; }
    else if (score === 3) { pct = "60%"; color = "#fdd835"; }
    else if (score === 4) { pct = "80%"; color = "#7cb342"; }
    else if (score >= 5) { pct = "100%"; color = "var(--success-color)"; }
    
    bar.style.width = pct;
    bar.style.backgroundColor = color;
});

const pickers = {
    c_vault_save: async () => setVal("c_vault", await invoke("pick_save_vault")),
    c_header_save: async () => setVal("c_header", await invoke("pick_save_header")),
    o_vault_open: async () => setVal("o_vault", await invoke("pick_open_file", { title: "Select vault.bin" })),
    o_header_open: async () => setVal("o_header", await invoke("pick_open_file", { title: "Select header" })),
};

const RECENT_KEY = "pv_recent_vaults";

function saveRecentVault(vaultPath, headerPath) {
    if (!vaultPath || !headerPath) return;
    let recents = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
    recents = recents.filter(r => r.vault !== vaultPath || r.header !== headerPath);
    recents.unshift({ vault: vaultPath, header: headerPath, name: vaultPath.split(/[\\/]/).pop() });
    if (recents.length > 5) recents.pop();
    localStorage.setItem(RECENT_KEY, JSON.stringify(recents));
    renderRecentVaults();
}

function renderRecentVaults() {
    const recents = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
    const container = $("recent-vaults-container");
    const list = $("recent-vaults-list");
    
    if (recents.length === 0) {
        if (container) container.classList.add("hidden");
        return;
    }
    
    if (container) container.classList.remove("hidden");
    if (list) list.innerHTML = "";
    
    recents.forEach(r => {
        const item = document.createElement("div");
        item.className = "recent-vault-item";
        item.innerHTML = `
            <div style="flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                <div style="font-weight: 500; color: var(--text-primary); margin-bottom: 2px;">${escapeHtml(r.name)}</div>
                <div style="font-size: 12px; color: var(--text-muted);">${escapeHtml(r.vault)}</div>
            </div>
            <button class="btn btn-secondary" style="padding: 6px 12px; font-size: 13px;">Open</button>
        `;
        item.querySelector("button").addEventListener("click", () => {
            $("o_vault").value = r.vault;
            $("o_header").value = r.header;
            $("o_pw").value = "";
            showStep("step-open-pw");
        });
        list.appendChild(item);
    });
}

document.querySelectorAll("[data-pick]").forEach((b) => {
    b.addEventListener("click", () => pickers[b.dataset.pick]());
});

function setVal(id, val) {
    if (val) {
        $(id).value = val;
        checkSameDrive();
    }
}

$("btn_create").addEventListener("click", async () => {
    try {
        showLoading();
        currentPassword = $("c_pw").value;
        if (isRawMode) {
            await invoke("create_raw_vault", {
                devicePath: selectedRawDrive,
                headerPath: $("c_header").value,
                password: $("c_pw").value,
            });
        } else {
            await invoke("create_vault", {
                vaultPath: $("c_vault").value,
                headerPath: $("c_header").value,
                password: $("c_pw").value,
                sizeMb: parseInt($("c_size").value, 10) || 0,
            });
        }
        $("c_pw").value = "";
        saveRecentVault(isRawMode ? selectedRawDrive : $("c_vault").value, $("c_header").value);
        showToast("Vault created successfully");
        await checkAppState();
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

// Shared state to know if we are mounted
let isVaultMounted = false;
let currentPassword = "";

$("btn_mount_ws")?.addEventListener("click", async () => {
    try {
        // Since we are unlocking in app, the header and vault paths are available via the UI spans, 
        // but we don't have the password anymore.
        // Wait, mount_drive requires password! 
        // If we want to mount from in-app, we MUST ask for password again, OR we can store it temporarily.
        // Let's ask for the password to mount using our custom modal!
        let pw = currentPassword;
        if (!pw) {
            pw = await showPromptModal(
                "Mount Drive",
                "Please re-enter your password to authorize mounting the drive:"
            );
        }
        
        if (!pw) {
            return;
        }

        showLoading();
        await invoke("mount_drive", {
            vaultPath: $("u_vault").textContent,
            headerPath: $("u_header").textContent,
            password: pw,
            drive: $("ws_drive").value,
        });
        showToast("Vault mounted on drive " + $("ws_drive").value, "ok");
        await checkAppState();
        
        // Открываем Explorer, чтобы пользователь видел диск (даже если он скрыт из-за запуска от админа)
        try {
            await invoke("open_explorer", { drive: $("ws_drive").value + ":\\" });
        } catch (e) {
            console.error("Failed to open explorer", e);
        }
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

$("btn_unmount_ws")?.addEventListener("click", async () => {
    try {
        showLoading();
        await invoke("unmount_drive");
        
        // Re-open in app seamlessly!
        if (currentPassword && $("u_vault").textContent && $("u_header").textContent) {
            try {
                await invoke("open_vault", {
                    vaultPath: $("u_vault").textContent,
                    headerPath: $("u_header").textContent,
                    password: currentPassword
                });
                showToast("Vault returned to App", "ok");
            } catch(e) {
                showToast("Failed to re-open vault in app: " + e, "err");
            }
        }
        
        await checkAppState();
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

$("btn_open_explorer_ws")?.addEventListener("click", async () => {
    const drive = $("ws_mounted_drive").textContent;
    await invoke("open_explorer", { drive }).catch(e => showToast(String(e), "err"));
});

$("btn_lock").addEventListener("click", async () => {
    currentPassword = "";
    if (isVaultMounted) {
        await invoke("unmount_drive");
        showToast("Unmounted and Locked", "ok");
    } else {
        await invoke("lock_vault");
        showToast("Vault locked", "ok");
    }
    await checkAppState();
});

$("btn_panic").addEventListener("click", async () => {
    const confirmed = await showModal(
        "Critical Action", 
        "Are you sure you want to BURN the header? Data will be permanently inaccessible without it. This action is irreversible.", 
        "Burn Header", 
        true
    );
    if (!confirmed) return;
    
    currentPassword = "";
    try {
        showLoading();
        if (isVaultMounted) {
            await invoke("panic_burn_mounted", { headerPath: $("u_header").textContent });
        } else {
            await invoke("panic_burn");
        }
        showToast("Header destroyed, session killed", "err");
        await checkAppState();
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

$("btn_settings")?.addEventListener("click", () => {
    $("set_old_pw").value = "";
    $("set_new_pw").value = "";
    $("set_new_size").value = "";
    $("settings-overlay").classList.remove("hidden");
});

$("btn_settings_close")?.addEventListener("click", () => {
    $("settings-overlay").classList.add("hidden");
});

$("btn_settings_save")?.addEventListener("click", async () => {
    try {
        showLoading();
        await invoke("settings_change", {
            vaultPath: $("u_vault").textContent,
            headerPath: $("u_header").textContent,
            oldPw: $("set_old_pw").value,
            newPw: $("set_new_pw").value,
            newSizeMb: parseInt($("set_new_size").value, 10) || 0,
        });
        
        $("set_old_pw").value = "";
        currentPassword = $("set_new_pw").value; // update cached password
        $("set_new_pw").value = "";
        $("set_new_size").value = "";
        
        $("settings-overlay").classList.add("hidden");
        showToast("Settings updated successfully", "ok");
        
        // Re-open vault with new password to keep session active
        await invoke("open_vault", {
            vaultPath: $("u_vault").textContent,
            headerPath: $("u_header").textContent,
            password: currentPassword
        });
        await checkAppState();
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

$("btn_open").addEventListener("click", async () => {
    try {
        showLoading();
        const pw = $("o_pw").value;
        currentPassword = pw;
        if (openRawMode) {
            // Флешка: RAW-том в приложении не открывается — монтируем как диск.
            const drive = $("ws_drive")?.value || "Z:";
            await invoke("mount_drive", {
                vaultPath: openDevice || "auto",
                headerPath: $("o_header").value,
                password: pw,
                drive,
            });
            // Показать пути в шапке смонтированного вида (нет in-app сессии).
            $("u_vault").textContent = openDevice || "Flash drive";
            $("u_header").textContent = $("o_header").value;
            $("o_pw").value = "";
            showToast("Mounted on " + drive, "ok");
        } else {
            await invoke("open_vault", {
                vaultPath: $("o_vault").value,
                headerPath: $("o_header").value,
                password: pw,
            });
            saveRecentVault($("o_vault").value, $("o_header").value);
            $("o_pw").value = "";
        }
        await checkAppState();
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

$("btn_add").addEventListener("click", async () => {
    try {
        const paths = await invoke("pick_files");
        if (paths && paths.length > 0) {
            showLoading();
            await invoke("add_files", { paths });
            await loadFiles();
            showToast("Files added successfully", "ok");
        }
    } catch (e) {
        showToast(String(e), "err");
    } finally {
        hideLoading();
    }
});

async function loadFiles() {
    const files = await invoke("list_files");
    const tbody = $("filelist");
    tbody.innerHTML = "";
    
    if (files.length === 0) {
        $("empty-state").classList.remove("hidden");
        $("file-table-elem").classList.add("hidden");
    } else {
        $("empty-state").classList.add("hidden");
        $("file-table-elem").classList.remove("hidden");
    }
    
    $("u_count").textContent = `${files.length} items`;
    
    for (const f of files) {
        const tr = document.createElement("tr");
        const ext = f.name.includes('.') ? f.name.split('.').pop().toUpperCase().slice(0, 4) : '·';
        tr.innerHTML = `
            <td>
                <div class="fn-cell">
                    <div class="fn-ext">${escapeHtml(ext)}</div>
                    <span class="fn-name">${escapeHtml(f.name)}</span>
                </div>
            </td>
            <td class="td-right td-size">${formatSize(f.size)}</td>
            <td class="td-right"><div class="row-actions"></div></td>
        `;

        const actions = tr.querySelector(".row-actions");

        const btnExtract = document.createElement("button");
        btnExtract.className = "row-btn";
        btnExtract.textContent = "Extract";
        btnExtract.onclick = () => extract(f.name);
        actions.appendChild(btnExtract);

        const btnDel = document.createElement("button");
        btnDel.className = "row-btn danger";
        btnDel.textContent = "Remove";
        btnDel.onclick = () => removeFile(f.name);
        actions.appendChild(btnDel);

        tbody.appendChild(tr);
    }
}

async function extract(name) {
    try {
        const dir = await invoke("pick_dest_dir");
        if (!dir) return;
        const out = await invoke("extract_file", { name, destDir: dir });
        showToast(`Extracted to: ${out}`);
    } catch (e) {
        showToast(String(e), "err");
    }
}

async function removeFile(name) {
    const confirmed = await showModal(
        "Remove File", 
        `Are you sure you want to remove "${name}" from the vault?`, 
        "Remove", 
        true
    );
    if (!confirmed) return;
    
    try {
        await invoke("remove_file", { name });
        await loadFiles();
    } catch (e) {
        showToast(String(e), "err");
    }
}


async function checkAppState() {
    try {
        const mounted = await invoke("is_mounted").catch(() => false);
        isVaultMounted = mounted;
        
        const st = await invoke("status").catch(() => null);

        // We combine the view: if mounted OR open in app, we show view-unlocked
        if (mounted || (st && st.open)) {
            showStep("view-unlocked");
            
            $("statusline").textContent = mounted ? "Mounted" : "Unlocked";
            $("statusline").style.color = "var(--success-color)";
            
            // Populate vault/header from either source
            if (st && st.open) {
                $("u_vault").textContent = st.vault_path;
                $("u_header").textContent = st.header_path;
            } else {
                // If the app restarted and we only know it's mounted, we might not have paths.
                if (!$("u_vault").textContent) {
                    $("u_vault").textContent = $("o_vault").value || "Unknown (Mounted)";
                    $("u_header").textContent = $("o_header").value || "Unknown (Mounted)";
                }
            }

            if (mounted) {
                $("ws_files").classList.add("hidden");
                $("ws_mounted").classList.remove("hidden");
                $("ws_mounted").style.display = "flex";
                if ($("ws_drive").value) {
                    $("ws_mounted_drive").textContent = $("ws_drive").value;
                }
            } else {
                $("ws_files").classList.remove("hidden");
                $("ws_mounted").classList.add("hidden");
                $("ws_mounted").style.display = "none";
                await loadFiles();
            }
        } else {
            $("statusline").textContent = "Locked";
            $("statusline").style.color = "var(--text-secondary)";
            showStep("step-action-select");
        }
    } catch (e) {
        console.error("Failed to check status", e);
    }
}

document.addEventListener("DOMContentLoaded", async () => {
    renderRecentVaults();
    
    // Check license status first
    const st = await refreshLicense();
    
    if (st && st.state === "licensed") {
        // Already licensed — skip license screen entirely
        await checkAppState();
    } else if (st && st.state === "trial") {
        // In trial — show license screen so user is aware, but let them continue
        showStep("step-license");
        // Check if vault was open before, but don't navigate away from license screen
    } else {
        // Expired or unknown — must see the license screen
        showStep("step-license");
    }
});

