const $ = (selector) => document.querySelector(selector);
let lastSMSCount = null;
let esimHealthPollTimer = null;
let esimHealthInFlight = false;
let networkTrafficTimer = null;
let networkTrafficPrevious = null;
let networkTrafficInFlight = false;
let callPollInFlight = false;
let lastActiveCallID = null;
let cellularPolicyBusy = false;
let gpsRefreshTimer = null;
let gpsRefreshInFlight = false;
let voWiFiPollTimer = null;
let voWiFiStatusInFlight = false;
let voWiFiSettingsLoaded = false;
let voWiFiPhase = "stopped";

function setThemePreference(theme) {
  if (theme === "light" || theme === "dark") {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("djonehub-theme", theme);
    localStorage.removeItem("vohive-theme");
  } else {
    delete document.documentElement.dataset.theme;
    localStorage.removeItem("djonehub-theme");
    localStorage.removeItem("vohive-theme");
  }
  document.querySelectorAll("[data-theme-option]").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.themeOption === theme));
  });
}

const savedTheme = localStorage.getItem("djonehub-theme") || localStorage.getItem("vohive-theme");
setThemePreference(savedTheme === "light" || savedTheme === "dark" ? savedTheme : "auto");
document.querySelectorAll("[data-theme-option]").forEach((button) => {
  button.addEventListener("click", () => setThemePreference(button.dataset.themeOption));
});

const operatorNames = new Map([
  ["CHN-UNICOM", "中国联通"],
  ["CHINA UNICOM", "中国联通"],
  ["UNICOM", "中国联通"],
  ["46001", "中国联通"],
  ["46006", "中国联通"],
  ["46009", "中国联通"],
  ["CHINA MOBILE", "中国移动"],
  ["CMCC", "中国移动"],
  ["CHN-CMCC", "中国移动"],
  ["46000", "中国移动"],
  ["46002", "中国移动"],
  ["46004", "中国移动"],
  ["46007", "中国移动"],
  ["46008", "中国移动"],
  ["CHINA TELECOM", "中国电信"],
  ["CHN-CT", "中国电信"],
  ["CTCC", "中国电信"],
  ["46003", "中国电信"],
  ["46005", "中国电信"],
  ["46011", "中国电信"],
  ["CBN", "中国广电"],
  ["CHN-CBN", "中国广电"],
  ["CHINA BROADNET", "中国广电"],
  ["46015", "中国广电"],
]);

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function renderCellularPolicy(state) {
  const button = $("#cellular-policy-toggle");
  const forceOff = Boolean(state?.force_off);
  const enabled = !forceOff;
  button.setAttribute("aria-checked", String(enabled));
  setNetworkTrafficPolling(enabled);
  button.title = forceOff
    ? "开启 Wi‑Fi 优先、4G 自动备用"
    : "关闭后强制禁止 Mac 使用 4G；短信和来电监控不受影响";
}

async function loadCellularPolicy() {
  try {
    renderCellularPolicy(await api("/api/network/cellular-policy"));
  } catch (error) {
    $("#cellular-policy-toggle").title = error.message;
  }
}

$("#cellular-policy-toggle").addEventListener("click", async () => {
  if (cellularPolicyBusy) return;
  cellularPolicyBusy = true;
  const button = $("#cellular-policy-toggle");
  button.disabled = true;
  const forceOff = button.getAttribute("aria-checked") === "true";
  try {
    const state = await api("/api/network/cellular-policy", {
      method: "POST",
      body: JSON.stringify({ force_off: forceOff }),
    });
    renderCellularPolicy(state);
    notice(forceOff ? "已强制关闭 4G，短信和来电监控保持运行" : "已恢复 Wi‑Fi 优先、4G 自动备用");
  } catch (error) {
    notice(error.message);
    await loadCellularPolicy();
  } finally {
    button.disabled = false;
    cellularPolicyBusy = false;
  }
});

function notice(message) {
  const el = $("#notice");
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(notice.timer);
  notice.timer = setTimeout(() => el.classList.remove("show"), 2600);
}

let modalResolve = null;

function closeModal(result = null) {
  const modal = $("#app-modal");
  modal.hidden = true;
  document.body.classList.remove("modal-open");
  if (modalResolve) {
    const resolve = modalResolve;
    modalResolve = null;
    resolve(result);
  }
}

function showModal({ title, message = "", fields = [], confirmLabel = "确定", danger = false }) {
  if (modalResolve) closeModal(null);
  const modal = $("#app-modal");
  const messageElement = $("#modal-message");
  const fieldsElement = $("#modal-fields");
  const confirmButton = $("#modal-confirm");
  $("#modal-title").textContent = title;
  messageElement.textContent = message;
  messageElement.hidden = !message;
  fieldsElement.replaceChildren(...fields.map((field) => {
    const label = document.createElement("label");
    label.className = "modal-field";
    const caption = document.createElement("span");
    caption.textContent = field.label;
    const input = document.createElement(field.type === "select" ? "select" : "input");
    input.name = field.name;
    if (field.type === "select") {
      (field.options || []).forEach((option) => {
        const item = document.createElement("option");
        item.value = String(option.value);
        item.textContent = option.label;
        input.append(item);
      });
    } else {
      input.type = field.type || "text";
      input.placeholder = field.placeholder || "";
      input.autocomplete = field.autocomplete || "off";
      if (field.inputMode) input.inputMode = field.inputMode;
    }
    input.value = field.value ?? "";
    if (field.required) input.required = true;
    label.append(caption, input);
    return label;
  }));
  confirmButton.textContent = confirmLabel;
  confirmButton.className = danger ? "danger modal-danger" : "";
  modal.hidden = false;
  document.body.classList.add("modal-open");
  const firstInput = fieldsElement.querySelector("input");
  setTimeout(() => (firstInput || confirmButton).focus(), 0);
  return new Promise((resolve) => { modalResolve = resolve; });
}

$("#modal-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const values = {};
  event.currentTarget.querySelectorAll(".modal-fields input, .modal-fields select").forEach((input) => {
    values[input.name] = input.value.trim();
  });
  closeModal(values);
});
$("#modal-cancel").addEventListener("click", () => closeModal(null));
$("#modal-close").addEventListener("click", () => closeModal(null));
$("#app-modal").addEventListener("click", (event) => {
  if (event.target === event.currentTarget) closeModal(null);
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("#app-modal").hidden) closeModal(null);
});

async function copySMSCode(code) {
  try {
    await navigator.clipboard.writeText(code);
    notice(`验证码 ${code} 已复制`);
  } catch (error) {
    notice("复制失败，请手动复制验证码");
  }
}

function renderHardwareDetails(status) {
  const panel = $("#hardware-details");
  const device = status.usb_device;
  if (!device && !status.discovery_error) {
    panel.hidden = true;
    panel.replaceChildren();
    return;
  }

  const title = document.createElement("strong");
  title.textContent = device ? "已检测到大疆 USB 设备" : "未检测到可用硬件";

  const detail = document.createElement("p");
  if (device) {
    const interfaceText = Array.isArray(device.interfaces)
      ? `${device.interfaces.length} 个 USB interface`
      : "interface 未知";
    detail.textContent = [
      `${device.vendor || "DJI"} ${device.product || ""}`.trim(),
      `${device.vendor_id}:${device.product_id}`,
      device.mode,
      interfaceText,
    ].filter(Boolean).join(" · ");
  } else {
    detail.textContent = status.discovery_error || "设备未枚举";
  }

  const hint = document.createElement("small");
  hint.textContent = status.discovery_error
    ? `当前限制：${status.discovery_error}`
    : "AT 串口可用后，短信和 eSIM/卡片操作会自动启用。";

  panel.hidden = false;
  panel.replaceChildren(title, detail, hint);
}

function renderCurrentPhoneNumber(value) {
  const number = String(value || "").trim();
  const output = $("#current-phone-number");
  const toggle = $("#toggle-current-phone");
  const copy = $("#copy-current-phone");
  output.dataset.value = number;
  output.textContent = number ? maskPhoneNumber(number) : "未读取";
  toggle.textContent = "显示";
  toggle.disabled = !number;
  copy.disabled = !number;
}

$("#toggle-current-phone").addEventListener("click", () => {
  const output = $("#current-phone-number");
  const toggle = $("#toggle-current-phone");
  const number = output.dataset.value || "";
  const hidden = toggle.textContent === "显示";
  output.textContent = hidden ? number : maskPhoneNumber(number);
  toggle.textContent = hidden ? "隐藏" : "显示";
});

$("#copy-current-phone").addEventListener("click", () => {
  const number = $("#current-phone-number").dataset.value || "";
  if (number) void copyIdentifier(number, "当前号码");
});

function setValue(id, text, tone = "") {
  const el = $(id);
  el.textContent = text || "--";
  el.className = tone;
}

function displayOperatorName(value) {
  const raw = String(value || "").trim();
  if (!raw) return "--";
  return operatorNames.get(raw.toUpperCase()) || raw;
}

function displayWorkMode(value) {
	if (value === null || value === undefined || value === "") {
	  return { label: "待读取", tone: "muted" };
	}
  switch (Number(value)) {
    case 0: return { label: "传统短信模式", tone: "muted" };
    case 1: return { label: "短信常驻 · 4G 备用", tone: "info" };
    case 2: return { label: "实验模式 2", tone: "warn" };
    case 3: return { label: "实验模式 3", tone: "warn" };
    default: return { label: "待读取", tone: "muted" };
  }
}

function signalTone(dbm) {
  const value = Number(dbm);
  if (!Number.isFinite(value) || value === 0) return "muted";
  if (value >= -65) return "good";
  if (value >= -75) return "signal-fair";
  if (value >= -85) return "warn";
  if (value >= -95) return "orange";
  return "bad";
}

async function loadStatus() {
  try {
    const status = await api("/api/status");
    renderCurrentPhoneNumber(status.phone_number);
    setValue("#operator", displayOperatorName(status.operator), status.operator ? "info" : "muted");
    setValue("#signal", status.signal_dbm ? `${status.signal_dbm} dBm` : "--", signalTone(status.signal_dbm));
    setValue("#network-mode", status.network_mode || status.reg_status_text || "--", status.network_mode ? "info" : "muted");
    setValue(
      "#sim",
      status.sim_inserted ? "已插入" : (status.usb_device ? "待读取" : "未检测到"),
      status.sim_inserted ? "good" : (status.usb_device ? "warn" : "bad"),
    );
    const workMode = Object.prototype.hasOwnProperty.call(status, "usbnet_mode")
      ? displayWorkMode(status.usbnet_mode)
      : displayWorkMode(null);
    setValue("#work-mode", workMode.label, workMode.tone);
    $("#device-summary").textContent =
      status.hardware_status || [status.imei, status.firmware].filter(Boolean).join(" · ") || "模块初始化中";
    renderHardwareDetails(status);
  } catch (error) {
    $("#device-summary").textContent = error.message;
  }
}

async function loadSMS() {
  const list = $("#sms-list");
  try {
    const [messages, status] = await Promise.all([
      api("/api/sms"),
      api("/api/sms/status"),
    ]);
    const pollText = status.polling
      ? `自动轮询 ${status.poll_interval_s || 8}s`
      : "自动轮询未启用";
    const cleanupText = status.auto_cleanup_me ? "自动清理 ME 已开启" : "自动清理 ME 未开启";
    const errorText = status.last_poll_error ? ` · 最近错误：${status.last_poll_error}` : "";
    $("#sms-status").textContent = `当前缓存 ${messages.length} 条短信 · ${pollText} · ${cleanupText}${errorText}`;
    if (lastSMSCount !== null && messages.length > lastSMSCount) {
      notice(`收到 ${messages.length - lastSMSCount} 条新短信`);
    }
    lastSMSCount = messages.length;
    if (!messages.length) {
      list.className = "list empty";
      list.textContent = "暂无短信";
      return;
    }
    list.className = "list";
    list.replaceChildren(...messages.map((message) => {
      const row = document.createElement("article");
      row.className = "item";
      const sender = document.createElement("strong");
      sender.textContent = message.sender || "未知号码";
      const content = document.createElement("p");
      content.textContent = message.content;
      const time = document.createElement("time");
      time.textContent = new Date(message.timestamp).toLocaleString();
      if (message.code) {
        const actions = document.createElement("div");
        actions.className = "sms-actions";
        const badge = document.createElement("span");
        badge.className = "code-badge";
        badge.textContent = `验证码 ${message.code}`;
        const copy = document.createElement("button");
        copy.className = "secondary compact";
        copy.type = "button";
        copy.textContent = "复制";
        copy.addEventListener("click", () => copySMSCode(message.code));
        actions.append(badge, copy, time);
        row.append(sender, content, actions);
      } else {
        row.append(sender, content, time);
      }
      return row;
    }));
  } catch (error) {
    $("#sms-status").textContent = `读取列表失败：${error.message}`;
    notice(error.message);
  }
}

function callStateLabel(call) {
  switch (call?.state) {
    case "incoming": return "正在来电";
    case "waiting": return "来电等待";
    case "active": return "通话已接通";
    case "dialing": return "正在拨号";
    case "alerting": return "等待接听";
    case "held": return "通话保持";
    default: return "通话状态";
  }
}

function renderCallHistory(history) {
  const list = $("#call-history");
  const rows = Array.isArray(history) ? history : [];
  $("#call-history-count").textContent = `${rows.length} 条`;
  if (!rows.length) {
    list.className = "list empty";
    list.textContent = "暂无记录";
    return;
  }
  list.className = "list";
  list.replaceChildren(...rows.map((call) => {
    const row = document.createElement("article");
    row.className = "item call-history-item";
    const number = document.createElement("strong");
    number.textContent = call.number || "未知号码";
    const state = document.createElement("p");
    state.textContent = call.missed ? "未接来电" : "通话结束";
    const time = document.createElement("time");
    time.textContent = new Date(call.started_at).toLocaleString();
    row.append(number, state, time);
    return row;
  }));
}

async function loadCalls() {
  if (callPollInFlight) return;
  callPollInFlight = true;
  try {
    const status = await api("/api/calls/status");
    const active = status.active;
    const panel = $("#active-call");
    const pollText = status.polling
      ? `每 ${status.poll_interval_s || 3} 秒检查`
      : "演示模式";
    $("#call-monitor-status").textContent = status.last_poll_error
      ? `${pollText} · ${status.last_poll_error}`
      : `${pollText} · 监听正常`;

    if (active) {
      panel.hidden = false;
      $("#active-call-label").textContent = callStateLabel(active);
      $("#active-call-number").textContent = active.number || "未知号码";
      $("#active-call-time").textContent = new Date(active.started_at).toLocaleString();
      $("#reject-call").hidden = !["incoming", "waiting", "active"].includes(active.state);
      if (active.id !== lastActiveCallID &&
          active.direction === "incoming" &&
          ["incoming", "waiting"].includes(active.state)) {
        notice(`来电：${active.number || "未知号码"}`);
      }
      lastActiveCallID = active.id;
    } else {
      panel.hidden = true;
      lastActiveCallID = null;
    }
    renderCallHistory(status.history);
  } catch (error) {
    $("#call-monitor-status").textContent = `监听异常：${error.message}`;
  } finally {
    callPollInFlight = false;
  }
}

function profileRows(value) {
  const groups = Array.isArray(value) ? value : value?.profiles || [];
  return groups.flatMap((group) =>
    (group.profiles || []).map((profile) => ({ ...profile, aid: group.aid_hex || "" })),
  );
}

function profileDisplayName(profile) {
  return profile?.name || profile?.service_provider_name || profile?.iccid || "未命名 Profile";
}

function activeProfile(profiles) {
  return profiles.find((profile) => profile.state === 1) || null;
}

function profileAPNSettings(profileAPNs, iccid) {
  const settings = profileAPNs?.[iccid] || {};
  return {
    selected_id: String(settings.selected_id || ""),
    configs: Array.isArray(settings.configs) ? settings.configs : [],
  };
}

function apnAuthLabel(value) {
  return ({ 0: "无", 1: "PAP", 2: "CHAP", 3: "PAP/CHAP" })[Number(value)] || "无";
}

async function editProfileAPN(profile, existing = null) {
  const values = await showModal({
    title: existing ? "修改 APN" : "添加 APN",
    message: `配置仅关联当前 Profile（ICCID 尾号 ${String(profile.iccid || "").slice(-4)}）。`,
    confirmLabel: "保存",
    fields: [
      { name: "name", label: "名称", value: existing?.name || "", placeholder: "例如 Talkmobile PAYG", required: true },
      { name: "apn", label: "APN", value: existing?.apn || "", placeholder: "例如 payg.talkmobile.co.uk", required: true },
      { name: "username", label: "用户名", value: existing?.username || "" },
      { name: "password", label: "密码", type: "password", value: existing?.password || "", autocomplete: "new-password" },
      { name: "mmsc", label: "MMSC", value: existing?.mmsc || "", placeholder: "http://..." },
      { name: "mms_proxy", label: "MMS Proxy", value: existing?.mms_proxy || "" },
      { name: "mms_port", label: "MMS Port", value: existing?.mms_port || "", inputMode: "numeric" },
      { name: "mcc", label: "MCC", value: existing?.mcc || "", inputMode: "numeric" },
      { name: "mnc", label: "MNC", value: existing?.mnc || "", inputMode: "numeric" },
      { name: "apn_type", label: "APN 类型", value: existing?.apn_type || "default,supl,mms" },
      {
        name: "pdp_type", label: "PDP 类型", type: "select", value: existing?.pdp_type || "IPV4V6",
        options: [{ value: "IPV4V6", label: "IPv4 / IPv6" }, { value: "IP", label: "IPv4" }, { value: "IPV6", label: "IPv6" }],
      },
      {
        name: "auth_type", label: "认证方式", type: "select", value: String(existing?.auth_type ?? 0),
        options: [{ value: 0, label: "无" }, { value: 1, label: "PAP" }, { value: 2, label: "CHAP" }, { value: 3, label: "PAP / CHAP" }],
      },
    ],
  });
  if (!values) return;
  try {
    const saved = await api("/api/esim/apns", {
      method: "PUT",
      body: JSON.stringify({
        iccid: profile.iccid,
        config: { ...values, id: existing?.id || "", auth_type: Number(values.auth_type) },
      }),
    });
    if (saved.settings?.selected_id === saved.config?.id) {
      await api("/api/esim/apns/select", {
        method: "POST",
        body: JSON.stringify({ iccid: profile.iccid, id: saved.config.id }),
      });
    }
    notice(existing ? "APN 已更新" : "APN 已添加");
    await loadESIM();
  } catch (error) {
    notice(error.message);
  }
}

async function selectProfileAPN(profile, id, label) {
  const active = profile.state === 1;
  const confirmed = await showModal({
    title: id ? "切换 APN" : "恢复模块默认 APN",
    message: id
      ? `将 ${profileDisplayName(profile)} 切换到 ${label}。`
      : active
        ? "将停止自动应用自定义 APN，并重启模块以恢复运营商默认配置。"
        : "将该 Profile 设为使用模块默认 APN。",
    confirmLabel: id ? "切换" : "恢复默认",
  });
  if (!confirmed) return;
  try {
    const result = await api("/api/esim/apns/select", {
      method: "POST",
      body: JSON.stringify({ iccid: profile.iccid, id }),
    });
    if (result.module_reboot_requested) {
      notice("已恢复模块默认选择，正在等待模块重连");
      setTimeout(loadESIM, 12000);
      return;
    }
    notice(result.applied ? `已切换到 ${label}` : result.message || "APN 选择已保存");
    await loadESIM();
  } catch (error) {
    notice(error.message);
  }
}

function renderProfileAPNs(profile, settings) {
  const panel = document.createElement("section");
  panel.className = "profile-apn-panel";
  const heading = document.createElement("div");
  heading.className = "profile-apn-heading";
  const title = document.createElement("strong");
  title.textContent = "APN 配置";
  const add = document.createElement("button");
  add.className = "secondary compact";
  add.type = "button";
  add.textContent = "添加 APN";
  add.addEventListener("click", () => editProfileAPN(profile));
  heading.append(title, add);

  const list = document.createElement("div");
  list.className = "profile-apn-list";
  const makeRow = (config, isDefault = false) => {
    const selected = isDefault ? settings.selected_id === "" : settings.selected_id === config.id;
    const row = document.createElement("div");
    row.className = `profile-apn-row ${selected ? "selected" : ""}`;
    const description = document.createElement("div");
    description.className = "profile-apn-description";
    const name = document.createElement("strong");
    name.textContent = isDefault ? "模块默认" : config.name;
    const detail = document.createElement("small");
    detail.textContent = isDefault
      ? "运营商自动配置"
      : [config.apn, config.pdp_type || "IPV4V6", apnAuthLabel(config.auth_type), config.apn_type].filter(Boolean).join(" · ");
    description.append(name, detail);
    const actions = document.createElement("div");
    actions.className = "profile-apn-actions";
    const use = document.createElement("button");
    use.className = selected ? "secondary compact" : "compact";
    use.type = "button";
    use.textContent = selected ? "当前" : "使用";
    use.disabled = selected;
    use.addEventListener("click", () => selectProfileAPN(profile, isDefault ? "" : config.id, isDefault ? "模块默认" : config.name));
    actions.append(use);
    if (!isDefault) {
      const edit = document.createElement("button");
      edit.className = "secondary compact";
      edit.type = "button";
      edit.textContent = "修改";
      edit.addEventListener("click", () => editProfileAPN(profile, config));
      const remove = document.createElement("button");
      remove.className = "secondary danger compact";
      remove.type = "button";
      remove.textContent = "删除";
      remove.disabled = selected;
      remove.addEventListener("click", async () => {
        const confirmed = await showModal({
          title: "删除 APN",
          message: `确定删除 ${config.name} 吗？`,
          confirmLabel: "删除",
          danger: true,
        });
        if (!confirmed) return;
        try {
          await api("/api/esim/apns", {
            method: "DELETE",
            body: JSON.stringify({ iccid: profile.iccid, id: config.id }),
          });
          notice("APN 已删除");
          await loadESIM();
        } catch (error) {
          notice(error.message);
        }
      });
      actions.append(edit, remove);
    }
    row.append(description, actions);
    return row;
  };
  list.append(makeRow({}, true), ...settings.configs.map((config) => makeRow(config)));
  panel.append(heading, list);
  return panel;
}

function maskIdentifier(value, keep = 4) {
  const text = String(value || "");
  if (text.length <= keep * 2) return text;
  return `${text.slice(0, keep)} ${"•".repeat(Math.max(4, text.length - keep * 2))} ${text.slice(-keep)}`;
}

function maskPhoneNumber(value) {
  const text = String(value || "").trim();
  const digitCount = [...text].filter((char) => /\d/.test(char)).length;
  if (digitCount <= 8) return text;
  let digitIndex = 0;
  return [...text].map((char) => {
    if (!/\d/.test(char)) return char;
    digitIndex += 1;
    return digitIndex > 4 && digitIndex <= digitCount - 4 ? "*" : char;
  }).join("");
}

async function copyIdentifier(value, label) {
  try {
    await navigator.clipboard.writeText(value);
    notice(`${label} 已复制`);
  } catch (error) {
    notice(`复制 ${label} 失败，请手动复制`);
  }
}

async function editProfileNote(profile, note) {
  const values = await showModal({
    title: "编辑模块资料",
    message: "这些资料保存在大疆模块中，并按 ICCID 与当前 Profile 关联。",
    confirmLabel: "保存",
    fields: [
      { name: "label", label: "模块内名称", value: note.label || "", placeholder: "可选" },
      { name: "phone", label: "模块号码", value: note.phone || "", placeholder: "可选" },
      { name: "tags", label: "用途标签", value: note.tags || "", placeholder: "例如：英国验证码" },
    ],
  });
  if (!values) return;
  try {
    await api("/api/esim/module-notes", {
      method: "PUT",
      body: JSON.stringify({ iccid: profile.iccid, label: values.label, phone: values.phone, tags: values.tags }),
    });
    notice("模块资料已保存");
    await loadESIM();
  } catch (error) {
    notice(error.message);
  }
}

function phonebookCheck(label, ok, detail) {
  const card = document.createElement("div");
  card.className = `phonebook-check ${ok ? "ok" : ""}`;
  const title = document.createElement("strong");
  title.textContent = label;
  const text = document.createElement("small");
  text.textContent = detail;
  card.append(title, text);
  return card;
}

async function probeESIMPhonebook() {
  const button = $("#probe-esim-phonebook");
  const status = $("#esim-phonebook-status");
  const resultPanel = $("#esim-phonebook-result");
  button.disabled = true;
  status.textContent = "正在检测卡内通讯录能力，不会写入联系人...";
  resultPanel.hidden = true;
  try {
    const result = await api("/api/esim/phonebook/probe", { method: "POST" });
    const supported = result.storage_supported && result.storage_selected;
    const portable = supported && result.read_supported && result.write_supported;
    status.textContent = portable
      ? "已确认当前 Profile 支持卡内通讯录读写；尚未写入任何联系人。"
      : "当前 Profile 未完整确认卡内通讯录读写能力；不会进行写入。";
    resultPanel.replaceChildren(
      phonebookCheck("SIM 通讯录", result.storage_supported, result.storage_supported ? "支持 SM 卡内存储" : "未发现 SM 卡内存储"),
      phonebookCheck("当前卡片", result.storage_selected, result.storage_selected ? "已安全选中 SM 存储" : "无法选中 SM 存储"),
      phonebookCheck("读取能力", result.read_supported, result.read_supported ? "模块支持读取卡内联系人" : "模块未确认读取命令"),
      phonebookCheck("写入接口", result.write_supported, result.write_supported ? "模块声明支持写入接口" : "模块未确认写入命令"),
      phonebookCheck("当前状态", supported, result.storage_status || "未返回容量信息"),
    );
    resultPanel.hidden = false;
  } catch (error) {
    status.textContent = `通讯录检测失败：${error.message}`;
  } finally {
    button.disabled = false;
  }
}

function esimEIDRows(value) {
  const eids = value?.chip_info?.eids;
  return Array.isArray(eids) ? eids : [];
}

function renderESIMChip(overview) {
  const panel = $("#esim-chip");
  const chip = overview?.chip_info || {};
  const eids = esimEIDRows(overview);
  if (!chip.sku_name && !chip.serial_number && !chip.firmware && !eids.length) {
    panel.hidden = true;
    panel.replaceChildren();
    return;
  }
  panel.hidden = false;
  panel.replaceChildren(
    diagnosticCard("卡类型", chip.sku_name || "eUICC/eSIM 卡片"),
    diagnosticCard("固件", chip.firmware || "--", chip.serial_number ? `序列号 ${chip.serial_number}` : ""),
    diagnosticCard("EID", eids.map((item) => item.eid).filter(Boolean).join(" · ") || "--"),
  );
}

function renderESIMEIDList(overview) {
  const eids = esimEIDRows(overview);
  if (!eids.length) return [];
  return eids.map((item) => {
    const row = document.createElement("article");
    row.className = "item esim-info-row";
    const name = document.createElement("strong");
    name.textContent = "已识别 eUICC";
    const detail = document.createElement("p");
    detail.textContent = [
      item.eid ? `EID ${item.eid}` : "",
      item.aid ? `AID ${item.aid}` : "",
      item.free_nvram ? `可用空间 ${item.free_nvram}` : "",
      item.firmware ? `固件 ${item.firmware}` : "",
    ].filter(Boolean).join("\n");
    const status = document.createElement("small");
    status.textContent = item.spec || item.spec_guess || "eSIM";
    row.append(name, detail, status);
    return row;
  });
}

function renderESIMEIDPanel(rows) {
  if (!rows.length) return null;
  const panel = document.createElement("details");
  panel.className = "esim-euicc-panel";
  const heading = document.createElement("summary");
  heading.className = "esim-euicc-heading";
  const title = document.createElement("strong");
  title.textContent = "已识别 eUICC";
  const hint = document.createElement("small");
  hint.textContent = rows.length > 1 ? `${rows.length} 张 eSIM 卡片` : "卡片信息";
  heading.append(title, hint);
  panel.append(heading, ...rows);
  return panel;
}

async function loadESIMHealth() {
  if (esimHealthInFlight) return;
  esimHealthInFlight = true;
  const section = $("#esim-runtime-section");
  const panel = $("#esim-runtime");
  section.hidden = false;
  panel.replaceChildren(diagnosticCard("Profile 检查", "正在检测"));
  try {
    const health = await api("/api/esim/health");
    if (health.card_type === "physical_sim") {
      section.hidden = true;
      return;
    }
    if (!health.active_profile) {
      panel.replaceChildren(diagnosticCard("Profile 检查", health.message || "未发现已启用 Profile"));
      return;
    }
    const profile = health.active_profile;
    const signal = Number.isFinite(health.signal_dbm) ? `${health.signal_dbm} dBm` : "--";
    panel.replaceChildren(
      diagnosticCard("当前启用", profileDisplayName(profile), profile.iccid ? `ICCID ${maskIdentifier(profile.iccid)}` : ""),
      diagnosticCard("模块实际卡", health.module_iccid ? maskIdentifier(health.module_iccid) : "--", health.imsi ? `IMSI ${health.imsi}` : ""),
      diagnosticCard("蜂窝注册", health.registration || "未注册", [displayOperatorName(health.operator), health.network_mode].filter(Boolean).join(" · ")),
      diagnosticCard("信号", signal, health.registered ? "模块已接管当前 Profile" : "等待网络注册"),
    );
  } catch (error) {
    panel.replaceChildren(diagnosticCard("Profile 检查", "暂时无法读取", error.message));
  } finally {
    esimHealthInFlight = false;
  }
}

function setESIMHealthPolling(enabled) {
  clearInterval(esimHealthPollTimer);
  esimHealthPollTimer = null;
  if (!enabled) return;
  esimHealthPollTimer = setInterval(() => {
    if ($("#esim").classList.contains("active")) void loadESIMHealth();
  }, 30000);
}

function diagnosticCard(label, value, detail = "") {
  const card = document.createElement("div");
  card.className = "diagnostic-card";
  const span = document.createElement("span");
  span.textContent = label;
  const strong = document.createElement("strong");
  strong.textContent = value || "--";
  card.append(span, strong);
  if (detail) {
    const small = document.createElement("small");
    small.textContent = detail;
    card.append(small);
  }
  return card;
}

const voWiFiPhaseLabels = {
  stopped: "未启动",
  starting: "正在启动",
  ready: "已注册",
  stopping: "正在停止",
  error: "启动失败",
};

function renderVoWiFiSettings(settings) {
  $("#vowifi-proxy-address").value = settings.proxy_address || "";
  $("#vowifi-proxy-node").value = settings.proxy_node || "";
  $("#vowifi-mcc").value = settings.mcc || "";
  $("#vowifi-mnc").value = settings.mnc || "";
  $("#vowifi-epdg").value = settings.epdg || "";
  $("#vowifi-clash-controller").value = settings.clash_controller || "";
  $("#vowifi-clash-secret").value = "";
  $("#vowifi-clash-secret").placeholder = settings.clash_secret_set ? "已配置（留空保持不变）" : "请输入 API 访问密钥";
  $("#vowifi-auto-start").checked = Boolean(settings.auto_start);
  $("#vowifi-route-label").textContent = `${settings.proxy_node || "英国节点"} · ${settings.mcc || "---"}/${settings.mnc || "--"}`;
  voWiFiSettingsLoaded = true;
}

function voWiFiSettingsPayload() {
  return {
    proxy_address: $("#vowifi-proxy-address").value.trim(),
    proxy_node: $("#vowifi-proxy-node").value.trim(),
    mcc: $("#vowifi-mcc").value.trim(),
    mnc: $("#vowifi-mnc").value.trim(),
    epdg: $("#vowifi-epdg").value.trim(),
    clash_controller: $("#vowifi-clash-controller").value.trim(),
    clash_secret: $("#vowifi-clash-secret").value.trim(),
    auto_start: $("#vowifi-auto-start").checked,
  };
}

async function saveVoWiFiSettings(showNotice = true) {
  const settings = await api("/api/vowifi/settings", {
    method: "PUT",
    body: JSON.stringify(voWiFiSettingsPayload()),
  });
  renderVoWiFiSettings(settings);
  if (showNotice) notice("VoWiFi 配置已保存");
  return settings;
}

function renderVoWiFiStatus(status) {
  const phase = status?.phase || "stopped";
  voWiFiPhase = phase;
  const state = $("#vowifi-status");
  state.dataset.phase = phase;
  const label = voWiFiPhaseLabels[phase] || phase;
  const error = status?.error ? ` · ${status.error}` : "";
  state.textContent = `${label} · ${status?.detail || ""}${error}`;
  $("#vowifi-start").disabled = ["starting", "ready", "stopping"].includes(phase);
  $("#vowifi-stop").disabled = !["starting", "ready", "stopping"].includes(phase) && !status?.radio_off;
  $("#vowifi-check").disabled = ["starting", "ready", "stopping"].includes(phase);
  document.querySelectorAll("#vowifi-settings-form input, #vowifi-settings-form button").forEach((control) => {
    control.disabled = ["starting", "ready", "stopping"].includes(phase);
  });
  $("#vowifi-runtime").replaceChildren(
    diagnosticCard("ePDG", status?.epdg || "--", status?.proxy_node || ""),
    diagnosticCard("P-CSCF", status?.pcscf || "--", status?.ims_ready ? "IMS 已注册" : "IMS 未注册"),
    diagnosticCard("隧道地址", status?.inner_ip || "--", (status?.dns_servers || []).join(" · ")),
    diagnosticCard("模块射频", status?.radio_off ? "已关闭" : "正常", status?.radio_off ? "CFUN=4" : "CFUN=1"),
    diagnosticCard("IKE/IPsec", status?.tunnel_ready ? "已建立" : "未建立", status?.tunnel_ready ? "用户态 ESP" : ""),
    diagnosticCard("IMS 短信发送", status?.sms_ready ? "可用" : "不可用", status?.imsi || ""),
  );
}

function renderVoWiFiReadiness(result) {
  const list = $("#vowifi-checks");
  const checks = Array.isArray(result?.checks) ? result.checks : [];
  if (!checks.length) {
    list.className = "list empty";
    list.textContent = "未返回检查结果";
    return;
  }
  list.className = "list";
  list.replaceChildren(...checks.map((check) => {
    const row = document.createElement("article");
    row.className = `item check-item ${check.ok ? "ok" : "bad"}`;
    const name = document.createElement("strong");
    name.textContent = check.label || check.id;
    const detail = document.createElement("p");
    detail.textContent = check.detail || "";
    const state = document.createElement("small");
    state.textContent = check.ok ? "通过" : (check.required ? "未通过" : "可选");
    row.append(name, detail, state);
    return row;
  }));
}

async function loadVoWiFiStatus() {
  if (voWiFiStatusInFlight) return;
  voWiFiStatusInFlight = true;
  try {
    renderVoWiFiStatus(await api("/api/vowifi/status"));
  } catch (error) {
    renderVoWiFiStatus({ phase: "error", detail: "状态读取失败", error: error.message });
  } finally {
    voWiFiStatusInFlight = false;
  }
}

async function checkVoWiFiReadiness() {
  if (["starting", "ready", "stopping"].includes(voWiFiPhase)) return null;
  const button = $("#vowifi-check");
  button.disabled = true;
  $("#vowifi-checks").className = "list empty";
  $("#vowifi-checks").textContent = "正在检查 SIM、SOCKS5、DNS、Clash 与 4G 策略...";
  try {
    const result = await api("/api/vowifi/readiness");
    renderVoWiFiSettings(result.settings || voWiFiSettingsPayload());
    renderVoWiFiReadiness(result);
    return result;
  } catch (error) {
    $("#vowifi-checks").textContent = error.message;
    notice(error.message);
    return null;
  } finally {
    button.disabled = ["starting", "ready", "stopping"].includes(voWiFiPhase);
  }
}

async function loadVoWiFiView() {
  try {
    if (!voWiFiSettingsLoaded) renderVoWiFiSettings(await api("/api/vowifi/settings"));
    await loadVoWiFiStatus();
    if (!document.querySelectorAll("#vowifi-checks .item").length) await checkVoWiFiReadiness();
  } catch (error) {
    notice(error.message);
  }
}

function setVoWiFiPolling(enabled) {
  if (voWiFiPollTimer) clearInterval(voWiFiPollTimer);
  voWiFiPollTimer = null;
  if (enabled) voWiFiPollTimer = setInterval(loadVoWiFiStatus, 2000);
}

function renderNetworkCheck(label, result) {
  const list = $("#network-checks");
  list.className = "list";
  const row = document.createElement("article");
  row.className = `item check-item ${result.ok ? "ok" : "bad"}`;
  const name = document.createElement("strong");
  name.textContent = label;
  const detail = document.createElement("p");
  detail.textContent = result.detail || result.summary || "";
  const status = document.createElement("small");
  status.textContent = result.ok ? "通过" : "未通过";
  row.append(name, detail, status);
  const existing = [...list.querySelectorAll(".item")].filter((item) => item.dataset.label !== label);
  row.dataset.label = label;
  list.replaceChildren(row, ...existing);
}

async function runNetworkCheck(label, path, button) {
  button.disabled = true;
  try {
    const result = await api(path, { method: "POST" });
    renderNetworkCheck(label, result);
    notice(result.summary || "检测完成");
  } catch (error) {
    renderNetworkCheck(label, { ok: false, summary: "检测失败", detail: error.message });
    notice(error.message);
  } finally {
    button.disabled = false;
  }
}

function renderGPS(state) {
  const grid = $("#gps-result");
  const status = $("#gps-status");
  const toggle = $("#gps-toggle");
  const headerToggle = $("#gps-header-toggle");
  const enabled = Boolean(state?.enabled);
  toggle.textContent = enabled ? "停止定位" : "启动定位";
  toggle.classList.toggle("danger", enabled);
  headerToggle.setAttribute("aria-checked", String(enabled));
  headerToggle.title = enabled ? "GPS 定位已开启，点击停止" : "默认关闭；开启后仅在本机读取定位信息";
  $("#gps-refresh").disabled = !enabled;
  if (!enabled) {
    status.textContent = "定位服务未启动。坐标只会保留在本机当前进程中。";
    grid.hidden = true;
    grid.replaceChildren();
    return;
  }
  const fix = state?.last_fix;
  if (!fix) {
    status.textContent = state?.last_error || "正在搜索卫星，请移至窗边或室外后等待。";
    grid.hidden = true;
    grid.replaceChildren();
    return;
  }
  status.textContent = `定位已更新；后台每 ${state.poll_interval_s || 15} 秒刷新一次。`;
  grid.hidden = false;
  grid.replaceChildren(
    diagnosticCard("纬度", fix.latitude || "未知", "本机显示，不上传"),
    diagnosticCard("经度", fix.longitude || "未知", "本机显示，不上传"),
    diagnosticCard("卫星数", fix.satellites || "未知", "模块本次定位使用的卫星数"),
    diagnosticCard("精度 HDOP", fix.hdop || "未知", "数值越小通常越稳定"),
    diagnosticCard("海拔", fix.altitude || "未知", "模块返回值"),
    diagnosticCard("定位时间", fix.utc || "未知", "模块 UTC 时间"),
  );
}

async function toggleGPS() {
  const pageButton = $("#gps-toggle");
  const headerButton = $("#gps-header-toggle");
  if (pageButton.disabled || headerButton.disabled) return;
  pageButton.disabled = true;
  headerButton.disabled = true;
  try {
    const status = await api("/api/gps");
    if (status.enabled) {
      await api("/api/gps/stop", { method: "POST" });
      notice("定位已停止");
    } else {
      await api("/api/gps/start", { method: "POST" });
      notice("定位已启动，请移至窗边或室外等待");
    }
    await loadGPS();
  } catch (error) {
    notice(error.message);
    await loadGPS();
  } finally {
    pageButton.disabled = false;
    headerButton.disabled = false;
  }
}

async function loadGPS() {
  if (gpsRefreshInFlight) return;
  gpsRefreshInFlight = true;
  try {
    renderGPS(await api("/api/gps"));
  } catch (error) {
    $("#gps-status").textContent = `定位服务不可用：${error.message}`;
  } finally {
    gpsRefreshInFlight = false;
  }
}

function setGPSPolling(enabled) {
  if (gpsRefreshTimer) {
    clearInterval(gpsRefreshTimer);
    gpsRefreshTimer = null;
  }
  if (enabled) gpsRefreshTimer = setInterval(loadGPS, 5000);
}

async function loadNetwork() {
  const grid = $("#network-grid");
  const ifaceList = $("#network-interfaces");
  $("#network-status").textContent = "正在读取网络诊断...";
  try {
    const diag = await api("/api/network");
    const active = Array.isArray(diag.active_contexts) ? diag.active_contexts.join(", ") : "";
    const apns = Array.isArray(diag.pdp_contexts)
      ? diag.pdp_contexts.map((ctx) => `${ctx.id}:${ctx.apn}`).join(" · ")
      : "";
    const addresses = Array.isArray(diag.pdp_addresses) ? diag.pdp_addresses.join(" · ") : "";
    const usb = diag.usb_device
      ? `${diag.usb_device.vendor || ""} ${diag.usb_device.product || ""} (${diag.usb_device.vendor_id}:${diag.usb_device.product_id})`
      : "未检测到";
    const route = diag.default_route || {};
    const routeText = route.interface
      ? `${route.interface}${route.gateway ? ` -> ${route.gateway}` : ""}`
      : "未知";
    grid.replaceChildren(
      diagnosticCard("USB 网卡", diag.usb_network_present ? "已识别" : "未识别", "macOS 是否出现可用 USB 网络接口"),
      diagnosticCard("默认出口", routeText, "当前 macOS 实际优先使用的网卡和网关"),
      diagnosticCard("usbnet", diag.usbnet_mode || "未知", "模块当前 USB 网络模式"),
      diagnosticCard("蜂窝数据", active ? `已激活 ${active}` : "未激活", "PDP context 激活状态"),
      diagnosticCard("蜂窝 IP", addresses || "无", "模块侧拿到的数据网络地址"),
      diagnosticCard("APN", apns || "无", "当前可见 PDP 配置"),
      diagnosticCard("USB 枚举", usb, diag.usb_device?.mode || ""),
    );

    const errorText = diag.errors ? ` · 错误：${Object.values(diag.errors).join("；")}` : "";
    $("#network-status").textContent = diag.usb_network_present
      ? `macOS 已识别 USB 网络接口${errorText}`
      : `蜂窝侧可能已通，但 macOS 尚未识别 USB 网卡${errorText}`;

    const interfaces = Array.isArray(diag.mac_interfaces) ? diag.mac_interfaces : [];
    if (!interfaces.length) {
      ifaceList.className = "list empty";
      ifaceList.textContent = "未读取到网络接口";
      return;
    }
    ifaceList.className = "list";
    ifaceList.replaceChildren(...interfaces.map((item) => {
      const row = document.createElement("article");
      row.className = "item";
      const name = document.createElement("strong");
      name.textContent = item.name;
      const detail = document.createElement("p");
      detail.textContent = [item.kind, item.status, item.ipv4].filter(Boolean).join(" · ");
      const status = document.createElement("small");
      status.textContent = item.status === "active" ? "active" : "inactive";
      row.append(name, detail, status);
      return row;
    }));
  } catch (error) {
    $("#network-status").textContent = `读取网络诊断失败：${error.message}`;
    grid.replaceChildren();
    ifaceList.className = "list empty";
    ifaceList.textContent = "读取失败";
    notice(error.message);
  }
}

function formatTrafficBytes(value) {
  const bytes = Math.max(0, Number(value || 0));
  const units = ["B", "KB", "MB", "GB", "TB"];
  let amount = bytes;
  let unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit += 1;
  }
  const digits = unit === 0 ? 0 : (amount >= 100 ? 0 : amount >= 10 ? 1 : 2);
  return `${amount.toFixed(digits)} ${units[unit]}`;
}

async function loadNetworkTraffic() {
  if (networkTrafficInFlight) return;
  networkTrafficInFlight = true;
  try {
    const sample = await api("/api/network/traffic");
    if (!sample.available) {
      networkTrafficPrevious = null;
      setValue("#traffic-rx-rate", "--", "muted");
      setValue("#traffic-tx-rate", "--", "muted");
      setValue("#traffic-session-rx", "--", "muted");
      setValue("#traffic-session-tx", "--", "muted");
      setValue("#traffic-session-total", "--", "muted");
      return;
    }

    let rxRate = 0;
    let txRate = 0;
    const previous = networkTrafficPrevious;
    if (previous && previous.interface === sample.interface) {
      const elapsed = (Number(sample.sampled_at_ms) - Number(previous.sampled_at_ms)) / 1000;
      if (elapsed > 0) {
        rxRate = Math.max(0, Number(sample.rx_bytes) - Number(previous.rx_bytes)) / elapsed;
        txRate = Math.max(0, Number(sample.tx_bytes) - Number(previous.tx_bytes)) / elapsed;
      }
    }
    networkTrafficPrevious = sample;
    setValue("#traffic-rx-rate", `${formatTrafficBytes(rxRate)}/s`, "neutral");
    setValue("#traffic-tx-rate", `${formatTrafficBytes(txRate)}/s`, "neutral");
    setValue("#traffic-session-rx", formatTrafficBytes(sample.session_rx_bytes), "neutral");
    setValue("#traffic-session-tx", formatTrafficBytes(sample.session_tx_bytes), "neutral");
    setValue("#traffic-session-total", formatTrafficBytes(sample.session_total_bytes), "emphasis");
    $("#traffic-session-total").title = "本次启动期间的下载与上传流量之和；关闭 DJOneHub 后清零";
  } catch (error) {
    setValue("#traffic-rx-rate", "--", "muted");
    setValue("#traffic-tx-rate", "--", "muted");
    setValue("#traffic-session-total", "--", "muted");
  } finally {
    networkTrafficInFlight = false;
  }
}

function setNetworkTrafficPolling(enabled) {
  clearInterval(networkTrafficTimer);
  networkTrafficTimer = null;
  if (!enabled) {
    networkTrafficPrevious = null;
    setValue("#traffic-rx-rate", "--", "muted");
    setValue("#traffic-tx-rate", "--", "muted");
    setValue("#traffic-session-rx", "--", "muted");
    setValue("#traffic-session-tx", "--", "muted");
    setValue("#traffic-session-total", "--", "muted");
    return;
  }
  void loadNetworkTraffic();
  networkTrafficTimer = setInterval(loadNetworkTraffic, 1000);
}

async function loadESIM() {
  const list = $("#esim-list");
  const status = $("#esim-status");
  const download = $("#esim-download-section");
  const runtime = $("#esim-runtime-section");
  const profilePanel = $("#esim-profile-panel");
  const phonebook = $("#esim-phonebook-section");
  $("#esim-chip").hidden = true;
  $("#esim-chip").replaceChildren();
  runtime.hidden = true;
  download.hidden = false;
  profilePanel.hidden = false;
  phonebook.hidden = false;
  list.className = "list empty";
  list.textContent = "正在读取 eUICC";
  status.textContent = "正在通过 AT+CCHO/CGLA 读取 eUICC/eSIM 卡片";
  try {
    const overview = await api("/api/esim");
    if (overview.card_type === "physical_sim") {
      status.textContent = overview.message;
      list.textContent = overview.message;
      download.hidden = true;
      profilePanel.hidden = true;
      phonebook.hidden = true;
      setESIMHealthPolling(false);
      return;
    }
    const [notesResponse, localNotesResponse, liveStatus, apnResponse] = await Promise.all([
      api("/api/esim/module-notes"),
      api("/api/esim/notes"),
      api("/api/status"),
      api("/api/esim/apns"),
    ]);
    const moduleNotes = notesResponse.notes || {};
    const localNotes = localNotesResponse.notes || {};
    const profileAPNs = apnResponse.profiles || {};
    const profiles = profileRows(overview);
    const eidRows = renderESIMEIDList(overview);
    const eidPanel = renderESIMEIDPanel(eidRows);
    renderESIMChip(overview);
    const profileCount = profiles.length;
    const eidCount = esimEIDRows(overview).length;
    const active = activeProfile(profiles);
    const livePhone = active && liveStatus.iccid === active.iccid
      ? String(liveStatus.phone_number || "").trim()
      : "";
    if (active && livePhone) {
      const cached = localNotes[active.iccid] || {};
      localNotes[active.iccid] = { ...cached, phone: livePhone };
      if (cached.phone !== livePhone) {
        try {
          await api("/api/esim/notes", {
            method: "PUT",
            body: JSON.stringify({
              iccid: active.iccid,
              label: cached.label || "",
              phone: livePhone,
              tags: cached.tags || "",
            }),
          });
        } catch (error) {
          console.warn("cache active Profile phone", error);
        }
      }
    }
    status.textContent = active
      ? `已读取：${eidCount} 个 eUICC，${profileCount} 个 Profile · 当前使用 ${profileDisplayName(active)}`
      : `已读取：${eidCount} 个 eUICC，${profileCount} 个 Profile · 未发现已启用 Profile`;
    if (!profiles.length) {
      if (eidRows.length) {
        list.className = "list";
        list.replaceChildren(eidPanel);
        return;
      }
      list.textContent = "未发现 eUICC/eSIM 卡片参数";
      return;
    }
    list.className = "list";
    const profileItems = profiles.map((profile) => {
      const moduleNote = moduleNotes[profile.iccid] || {};
      const cachedNote = localNotes[profile.iccid] || {};
      const note = {
        label: moduleNote.label || cachedNote.label || "",
        phone: (profile.state === 1 ? livePhone : "") || moduleNote.phone || cachedNote.phone || "",
        tags: moduleNote.tags || cachedNote.tags || "",
      };
      const row = document.createElement("article");
      row.className = `item esim-profile ${profile.state === 1 ? "active" : ""}`;
      const name = document.createElement("strong");
      name.textContent = note.label || profileDisplayName(profile);
      const detail = document.createElement("p");
      detail.textContent = [
        note.label && note.label !== profileDisplayName(profile) ? `卡内名称：${profileDisplayName(profile)}` : "",
        profile.service_provider_name ? `服务商：${profile.service_provider_name}` : "",
        profile.class_text ? `类型：${profile.class_text}` : "",
        note.tags ? `标签：${note.tags}` : "",
      ].filter(Boolean).join("\n");
      const metadata = document.createElement("div");
      metadata.className = "profile-metadata";
      {
        const phoneRow = document.createElement("div");
        phoneRow.className = "profile-identifier-row";
        const phone = document.createElement("code");
        phone.className = "profile-iccid";
        phone.textContent = note.phone ? `模块号码 ${maskPhoneNumber(note.phone)}` : "模块号码 未读取";
        const revealPhone = document.createElement("button");
        revealPhone.className = "secondary compact profile-toggle-button";
        revealPhone.type = "button";
        revealPhone.textContent = "显示";
        revealPhone.disabled = !note.phone;
        revealPhone.addEventListener("click", () => {
          const hidden = revealPhone.textContent === "显示";
          phone.textContent = `模块号码 ${hidden ? note.phone : maskPhoneNumber(note.phone)}`;
          revealPhone.textContent = hidden ? "隐藏" : "显示";
        });
        const copyPhone = document.createElement("button");
        copyPhone.className = "secondary compact profile-copy-button";
        copyPhone.type = "button";
        copyPhone.textContent = "复制号码";
        copyPhone.disabled = !note.phone;
        copyPhone.addEventListener("click", () => copyIdentifier(note.phone, "模块号码"));
        phoneRow.append(phone, revealPhone, copyPhone);
        metadata.append(phoneRow);
      }
      if (profile.iccid) {
        const iccidRow = document.createElement("div");
        iccidRow.className = "profile-identifier-row";
        const iccid = document.createElement("code");
        iccid.className = "profile-iccid";
        iccid.textContent = `ICCID ${maskIdentifier(profile.iccid)}`;
        const reveal = document.createElement("button");
        reveal.className = "secondary compact profile-toggle-button";
        reveal.type = "button";
        reveal.textContent = "显示";
        reveal.addEventListener("click", () => {
          const hidden = reveal.textContent === "显示";
          iccid.textContent = `ICCID ${hidden ? profile.iccid : maskIdentifier(profile.iccid)}`;
          reveal.textContent = hidden ? "隐藏" : "显示";
        });
        const copy = document.createElement("button");
        copy.className = "secondary compact profile-copy-button";
        copy.type = "button";
        copy.textContent = "复制 ICCID";
        copy.addEventListener("click", () => copyIdentifier(profile.iccid, "ICCID"));
        iccidRow.append(iccid, reveal, copy);
        metadata.append(iccidRow);
      }
      const actionBox = document.createElement("div");
      actionBox.className = "profile-actions";
      if (profile.state !== 1) {
        const button = document.createElement("button");
        button.className = "compact";
        button.textContent = "启用";
        button.addEventListener("click", async () => {
          const label = profileDisplayName(profile);
          const confirmed = await showModal({
            title: "启用 Profile",
            message: `确定启用 ${label} 吗？当前正在使用的 eSIM Profile 会被切换。`,
            confirmLabel: "启用",
          });
          if (!confirmed) {
            return;
          }
          button.disabled = true;
          button.textContent = "切换中";
          try {
            const result = await api("/api/esim/switch", {
              method: "POST",
              body: JSON.stringify({ iccid: profile.iccid, aid: profile.aid || "" }),
            });
            if (result.module_reboot_requested) {
              status.textContent = `已切换到 ${label}；模块正在重启，等待新 Profile 接管（约 ${result.reconnect_wait_seconds || 10} 秒）`;
              notice(`已切换 ${label}，模块正在重新读取新卡`);
              setTimeout(async () => {
                await loadESIM();
                await loadStatus();
              }, (result.reconnect_wait_seconds || 10) * 1000);
            } else {
              status.textContent = `Profile 已切换到 ${label}，但模块重启未确认：${result.module_reboot_warning || "请手动重启后再读取号码"}`;
              notice("Profile 已切换，模块重启未确认");
              await loadESIM();
            }
          } catch (error) {
            status.textContent = `切换失败：${error.message}`;
            notice(error.message);
            button.disabled = false;
            button.textContent = "启用";
          }
        });
        actionBox.append(button);
      } else {
        const button = document.createElement("button");
        button.className = "secondary compact";
        button.type = "button";
        button.textContent = "启用";
        button.disabled = true;
        actionBox.append(button);
      }
      const rename = document.createElement("button");
      rename.className = "secondary compact";
      rename.type = "button";
      rename.textContent = "改名";
      rename.addEventListener("click", async () => {
        const values = await showModal({
          title: "修改 Profile 名称",
          message: "名称将写入 eUICC 卡片内部的 Profile nickname。",
          confirmLabel: "保存",
          fields: [{ name: "name", label: "Profile 名称", value: profileDisplayName(profile), required: true }],
        });
        if (!values?.name) return;
        rename.disabled = true;
        try {
          await api("/api/esim/profile", { method: "PATCH", body: JSON.stringify({ iccid: profile.iccid, aid: profile.aid || "", name: values.name }) });
          notice("Profile 名称已修改");
          await loadESIM();
        } catch (error) { notice(error.message); } finally { rename.disabled = false; }
      });
      const localNote = document.createElement("button");
      localNote.className = "secondary compact";
      localNote.type = "button";
      localNote.textContent = "模块资料";
      localNote.addEventListener("click", () => editProfileNote(profile, note));
      const remove = document.createElement("button");
      remove.className = "secondary danger compact";
      remove.type = "button";
      remove.textContent = "删除";
      remove.disabled = profile.state === 1;
      remove.addEventListener("click", async () => {
        const last4 = String(profile.iccid || "").slice(-4);
        const values = await showModal({
          title: "删除 Profile",
          message: `删除不可恢复。请输入 ICCID 后四位 ${last4} 确认。`,
          confirmLabel: "删除",
          danger: true,
          fields: [{ name: "confirmation", label: "ICCID 后四位", required: true }],
        });
        if (!values) return;
        if (values.confirmation !== last4) {
          notice("ICCID 后四位不匹配，未执行删除");
          return;
        }
        remove.disabled = true;
        try {
          await api("/api/esim/profile", { method: "DELETE", body: JSON.stringify({ iccid: profile.iccid, aid: profile.aid || "" }) });
          notice("Profile 已删除");
          await loadESIM();
        } catch (error) { notice(error.message); } finally { remove.disabled = false; }
      });
      actionBox.append(localNote, rename, remove);
      const description = document.createElement("div");
      description.className = "profile-description";
      description.append(detail, metadata, renderProfileAPNs(profile, profileAPNSettings(profileAPNs, profile.iccid)));
      row.append(name, description, actionBox);
      return row;
    });
    list.replaceChildren(...(eidPanel ? [eidPanel] : []), ...profileItems);
    void loadESIMHealth();
    setESIMHealthPolling(true);
  } catch (error) {
    status.textContent = `读取失败：${error.message}`;
    list.textContent = error.message;
    setESIMHealthPolling(false);
  }
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab, .view").forEach((el) => el.classList.remove("active"));
    tab.classList.add("active");
    $(`#${tab.dataset.view}`).classList.add("active");
    if (tab.dataset.view === "esim") loadESIM();
    else setESIMHealthPolling(false);
    if (tab.dataset.view === "network") loadNetwork();
    if (tab.dataset.view === "vowifi") {
      void loadVoWiFiView();
      setVoWiFiPolling(true);
    } else {
      setVoWiFiPolling(false);
    }
    if (tab.dataset.view === "gps") {
      void loadGPS();
      setGPSPolling(true);
    } else {
      setGPSPolling(false);
    }
  });
});

$("#esim-download-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const confirmed = await showModal({
    title: "下载新的 Profile",
    message: "将向 SM-DP+ 服务器下载并写入新的 eSIM Profile。写入期间请勿拔出模块。",
    confirmLabel: "开始下载",
  });
  if (!confirmed) return;
  const button = event.currentTarget.querySelector("button[type=submit]");
  const status = $("#esim-download-status");
  button.disabled = true;
  status.textContent = "正在下载并写入 Profile，请勿拔出模块...";
  try {
    const result = await api("/api/esim/download", { method: "POST", body: JSON.stringify({
      smdp: $("#esim-smdp").value, matching_id: $("#esim-matching-id").value,
      confirmation_code: $("#esim-confirmation-code").value, imei: $("#esim-imei").value, aid: $("#esim-aid").value,
    }) });
    status.textContent = result.message || "Profile 下载完成，正在重新读取卡片";
    notice("Profile 下载完成");
    await loadESIM();
  } catch (error) { status.textContent = `下载失败：${error.message}`; notice(error.message); } finally { button.disabled = false; }
});

$("#send-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  const originalLabel = button.textContent;
  button.disabled = true;
  button.textContent = "发送中";
  try {
    const result = await api("/api/sms/send", {
      method: "POST",
      body: JSON.stringify({ phone: $("#phone").value, message: $("#message").value }),
    });
    $("#message").value = "";
    const segments = Number(result.segments || 1);
    notice(segments > 1 ? `短信已发送（${segments} 个分片）` : "短信已发送");
  } catch (error) {
    notice(error.message);
  } finally {
    button.disabled = false;
    button.textContent = originalLabel;
  }
});

$("#vowifi-settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#vowifi-save");
  button.disabled = true;
  try {
    await saveVoWiFiSettings();
    await checkVoWiFiReadiness();
  } catch (error) {
    notice(error.message);
  } finally {
    await loadVoWiFiStatus();
  }
});

$("#vowifi-check").addEventListener("click", async () => {
  try {
    await saveVoWiFiSettings(false);
    await checkVoWiFiReadiness();
  } catch (error) {
    notice(error.message);
  }
});

$("#vowifi-start").addEventListener("click", async () => {
  const button = $("#vowifi-start");
  button.disabled = true;
  try {
    await saveVoWiFiSettings(false);
    const readiness = await checkVoWiFiReadiness();
    if (!readiness?.ready) {
      notice("VoWiFi 启动检查未全部通过");
      return;
    }
    const confirmed = await showModal({
      title: "启动 VoWiFi",
      message: "模块蜂窝射频将切换到 CFUN=4；ePDG 和 IMS 只走已配置的英国节点。",
      confirmLabel: "继续启动",
    });
    if (!confirmed) return;
    renderVoWiFiStatus(await api("/api/vowifi/start", { method: "POST" }));
    setVoWiFiPolling(true);
    notice("请确认 macOS 管理员授权框");
  } catch (error) {
    notice(error.message);
  } finally {
    await loadVoWiFiStatus();
  }
});

$("#vowifi-stop").addEventListener("click", async () => {
  const button = $("#vowifi-stop");
  button.disabled = true;
  try {
    renderVoWiFiStatus(await api("/api/vowifi/stop", { method: "POST" }));
    notice("VoWiFi 已停止，模块射频已恢复");
    await Promise.all([loadStatus(), loadSMS()]);
  } catch (error) {
    notice(error.message);
    await loadVoWiFiStatus();
  } finally {
    await loadVoWiFiStatus();
  }
});

$("#at-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const output = $("#at-output");
  output.textContent = "执行中";
  try {
    const result = await api("/api/at", {
      method: "POST",
      body: JSON.stringify({ command: $("#at-command").value }),
    });
    output.textContent = result.response || "OK";
  } catch (error) {
    output.textContent = error.message;
  }
});

$("#refresh").addEventListener("click", async () => {
  await Promise.all([loadStatus(), loadSMS()]);
  notice("状态已刷新");
});
$("#refresh-sms").addEventListener("click", async () => {
  const button = $("#refresh-sms");
  button.disabled = true;
  $("#sms-status").textContent = "正在读取短信...";
  try {
    const result = await api("/api/sms/refresh", { method: "POST" });
    await loadSMS();
    $("#sms-status").textContent = `短信读取完成：${result.count ?? "未知"} 条`;
    notice("短信读取完成");
  } catch (error) {
    $("#sms-status").textContent = `读取短信失败：${error.message}`;
    notice(error.message);
  } finally {
    button.disabled = false;
  }
});
$("#clear-module-sms").addEventListener("click", async () => {
  const confirmed = await showModal({
    title: "清空模块旧短信",
    message: "只会清空模块内部 ME 存储里的旧短信，不会删除 SIM 卡短信。",
    confirmLabel: "确认清空",
    danger: true,
  });
  if (!confirmed) return;
  const button = $("#clear-module-sms");
  button.disabled = true;
  $("#sms-status").textContent = "正在清空模块内部旧短信...";
  try {
    const result = await api("/api/sms/clear-module", { method: "POST" });
    $("#sms-status").textContent = `模块旧短信已清理：${result.before ?? 0} -> ${result.after ?? 0} 条`;
    await loadSMS();
    notice("模块旧短信已清理");
  } catch (error) {
    $("#sms-status").textContent = `清理模块旧短信失败：${error.message}`;
    notice(error.message);
  } finally {
    button.disabled = false;
  }
});
$("#refresh-esim").addEventListener("click", loadESIM);
$("#probe-esim-phonebook").addEventListener("click", probeESIMPhonebook);
$("#refresh-network").addEventListener("click", loadNetwork);
$("#gps-toggle").addEventListener("click", toggleGPS);
$("#gps-header-toggle").addEventListener("click", toggleGPS);
$("#gps-refresh").addEventListener("click", async () => {
  const button = $("#gps-refresh");
  button.disabled = true;
  try {
    const fix = await api("/api/gps/refresh", { method: "POST" });
    renderGPS({ enabled: true, last_fix: fix, poll_interval_s: 15 });
    notice("定位已刷新");
  } catch (error) {
    notice(error.message);
    await loadGPS();
  } finally {
    button.disabled = false;
  }
});
$("#check-4g-route").addEventListener("click", () =>
  runNetworkCheck("4G 出口", "/api/network/check-4g", $("#check-4g-route")));
$("#check-proxy-route").addEventListener("click", () =>
  runNetworkCheck("代理", "/api/network/check-proxy", $("#check-proxy-route")));
$("#reject-call").addEventListener("click", async () => {
  const button = $("#reject-call");
  button.disabled = true;
  try {
    await api("/api/calls/reject", { method: "POST" });
    notice("已发送拒接指令");
    await loadCalls();
  } catch (error) {
    notice(`拒接失败：${error.message}`);
  } finally {
    button.disabled = false;
  }
});

loadStatus();
loadSMS();
loadCalls();
loadCellularPolicy();
loadGPS();
setNetworkTrafficPolling(true);
setInterval(loadStatus, 10000);
setInterval(loadSMS, 5000);
setInterval(loadCalls, 2000);
setInterval(loadCellularPolicy, 10000);
setInterval(loadGPS, 10000);
