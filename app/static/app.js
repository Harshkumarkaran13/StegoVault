"use strict";

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const state = { payloadMode: "text", carrier: null, encoded: null, recovered: null, toastTimer: null };

function showToast(message, error = false) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.toggle("error", error);
  toast.classList.add("show");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => toast.classList.remove("show"), 3200);
}

function formatBytes(value) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

function bytesFromBase64(value) {
  const raw = atob(value);
  const bytes = new Uint8Array(raw.length);
  for (let index = 0; index < raw.length; index += 1) bytes[index] = raw.charCodeAt(index);
  return bytes;
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

async function responseJson(response) {
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || `Request failed (${response.status}).`);
  return data;
}

function setBusy(button, busy, text) {
  if (!button.dataset.idleText) button.dataset.idleText = button.innerHTML;
  button.disabled = busy;
  button.innerHTML = busy
    ? `<span class="button-icon">◌</span> ${text}<span class="button-end">…</span>`
    : button.dataset.idleText;
}

function setTab(name) {
  const recover = name === "recover";
  $("#encode-panel").classList.toggle("hidden", recover);
  $("#encode-panel").classList.toggle("active-panel", !recover);
  $("#recover-panel").classList.toggle("hidden", !recover);
  $("#recover-panel").classList.toggle("active-panel", recover);
  $$(`[data-tab]`).forEach((button) => button.classList.toggle("active", button.dataset.tab === name));
  $("#crumb-title").textContent = recover ? "Recover a payload" : "Protect a payload";
  $("#page-title").textContent = recover
    ? "Recover an encrypted payload from an image"
    : "Hide an encrypted payload in an image";
  $(".lead").textContent = recover
    ? "Select the carrier and enough matching recovery shares to verify and download the original payload."
    : "Choose a cover image, encrypt a message or file, then save the carrier and recovery shares.";
  $("#encode-result").classList.add("hidden");
  $("#recover-result").classList.add("hidden");
}

function setPayloadMode(mode) {
  state.payloadMode = mode;
  const file = mode === "file";
  $("#text-payload").classList.toggle("hidden", file);
  $("#file-payload").classList.toggle("hidden", !file);
  $("#payload-text").required = !file;
  $("#payload-text").disabled = file;
  $("#payload-file").required = file;
  $("#payload-file").disabled = !file;
  $$("[data-payload]").forEach((button) => button.classList.toggle("active", button.dataset.payload === mode));
}

async function inspectCover(file) {
  state.carrier = file;
  $("#cover-empty").classList.add("hidden");
  $("#cover-preview").classList.remove("hidden");
  $("#preview-image").src = URL.createObjectURL(file);
  $("#cover-name").textContent = file.name;
  $("#cover-size").textContent = `${formatBytes(file.size)} · checking DCT capacity…`;
  $("#capacity-text").textContent = "";
  try {
    const form = new FormData();
    form.append("image", file);
    const info = await responseJson(await fetch("/api/capacity", { method: "POST", body: form }));
    $("#cover-size").textContent = `${info.width} × ${info.height} px · ${formatBytes(file.size)}`;
    $("#capacity-text").textContent = `Approx. ${formatBytes(info.estimated_payload_bytes)} payload capacity`;
  } catch (error) {
    $("#cover-size").textContent = `${formatBytes(file.size)} · capacity not available`;
    showToast(error.message, true);
  }
}

function renderEncoded(result) {
  state.encoded = result;
  const stats = result.stats;
  const items = [
    ["IMAGE", `${stats.width} × ${stats.height}`],
    ["ENCRYPTED", formatBytes(stats.payload_bytes)],
    ["VISUAL QUALITY", `${stats.psnr_db} dB PSNR`],
    ["RECOVERY", `${result.threshold} of ${result.total_shares} shares`],
  ];
  const statsRoot = $("#result-stats");
  statsRoot.replaceChildren();
  for (const [label, value] of items) {
    const card = document.createElement("div");
    card.className = "stat";
    const name = document.createElement("span");
    name.textContent = label;
    const number = document.createElement("b");
    number.textContent = value;
    card.append(name, number);
    statsRoot.append(card);
  }
  $("#shares-caption").textContent = `Keep any ${result.threshold} of ${result.total_shares} shares`;
  const shareButtons = $("#share-buttons");
  shareButtons.replaceChildren();
  result.shares.forEach((share, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "share-download";
    button.textContent = `Share ${String(index + 1).padStart(2, "0")} ↓`;
    button.addEventListener("click", () => {
      const body = `${JSON.stringify(share, null, 2)}\n`;
      saveBlob(new Blob([body], { type: "application/json" }), `stegovault-share-${String(index + 1).padStart(2, "0")}.svshare`);
    });
    shareButtons.append(button);
  });
  $("#download-carrier").onclick = () => saveBlob(
    new Blob([bytesFromBase64(result.carrier_png_base64)], { type: "image/png" }),
    result.carrier_filename,
  );
  $("#encode-result").classList.remove("hidden");
  $("#encode-result").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function encode(event) {
  event.preventDefault();
  const image = $("#cover-image").files[0];
  const text = $("#payload-text").value;
  const payloadFile = $("#payload-file").files[0];
  if (!image) return showToast("Choose a cover image first.", true);
  if (state.payloadMode === "text" && !text.trim()) return showToast("Write a message to protect.", true);
  if (state.payloadMode === "file" && !payloadFile) return showToast("Choose a file to protect.", true);
  const threshold = Number($("#threshold").value);
  const total = Number($("#total-shares").value);
  const form = new FormData();
  form.append("image", image);
  form.append("payload_text", state.payloadMode === "text" ? text : "");
  form.append("threshold", String(threshold));
  form.append("total_shares", String(total));
  form.append("arnold_iterations", "7");
  if (state.payloadMode === "file") form.append("payload_file", payloadFile);
  const button = $("#encode-button");
  setBusy(button, true, "Encrypting & embedding");
  $("#encode-result").classList.add("hidden");
  try {
    const result = await responseJson(await fetch("/api/encode", { method: "POST", body: form }));
    renderEncoded(result);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    setBusy(button, false, "");
  }
}

function renderRecovered(result) {
  state.recovered = result;
  const bytes = bytesFromBase64(result.content_base64);
  const filename = result.filename || "recovered-payload.bin";
  $("#recover-file-meta").textContent = `${filename} · ${formatBytes(result.content_bytes)} · AES-GCM authenticated`;
  $("#download-payload-name").textContent = filename;
  $("#download-payload").onclick = () => saveBlob(new Blob([bytes], { type: result.mime_type || "application/octet-stream" }), filename);
  const textWrap = $("#recovered-text-wrap");
  if (result.kind === "text") {
    textWrap.classList.remove("hidden");
    $("#recovered-text").textContent = new TextDecoder().decode(bytes);
  } else {
    textWrap.classList.add("hidden");
    $("#recovered-text").textContent = "";
  }
  $("#recover-result").classList.remove("hidden");
  $("#recover-result").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function recover(event) {
  event.preventDefault();
  const image = $("#recover-image").files[0];
  const shares = [...$("#recover-shares").files];
  if (!image) return showToast("Choose the encoded carrier image.", true);
  if (shares.length < 2) return showToast("Choose at least two recovery shares.", true);
  const form = new FormData();
  form.append("image", image);
  shares.forEach((share) => form.append("shares", share));
  const button = $("#recover-button");
  setBusy(button, true, "Checking shares & decrypting");
  $("#recover-result").classList.add("hidden");
  try {
    const result = await responseJson(await fetch("/api/recover", { method: "POST", body: form }));
    renderRecovered(result);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    setBusy(button, false, "");
  }
}

function updateThresholdOptions() {
  const total = Number($("#total-shares").value);
  const select = $("#threshold");
  const old = Number(select.value);
  select.replaceChildren();
  for (let required = 2; required <= total; required += 1) {
    const option = document.createElement("option");
    option.value = String(required);
    option.textContent = `${required} of ${total}`;
    select.append(option);
  }
  select.value = String(Math.min(Math.max(old, 2), total));
}

function initialize() {
  $$(`[data-tab]`).forEach((button) => button.addEventListener("click", () => setTab(button.dataset.tab)));
  $$(`[data-payload]`).forEach((button) => button.addEventListener("click", () => setPayloadMode(button.dataset.payload)));
  $("#encode-form").addEventListener("submit", encode);
  $("#recover-form").addEventListener("submit", recover);
  $("#total-shares").addEventListener("change", updateThresholdOptions);
  $("#cover-image").addEventListener("change", (event) => {
    if (event.target.files[0]) inspectCover(event.target.files[0]);
  });
  $("#clear-cover").addEventListener("click", (event) => {
    event.preventDefault();
    event.stopPropagation();
    state.carrier = null;
    $("#cover-image").value = "";
    $("#cover-preview").classList.add("hidden");
    $("#cover-empty").classList.remove("hidden");
    $("#preview-image").removeAttribute("src");
  });
  $("#cover-drop").addEventListener("dragover", (event) => {
    event.preventDefault();
    $("#cover-drop").classList.add("dragging");
  });
  $("#cover-drop").addEventListener("dragleave", () => $("#cover-drop").classList.remove("dragging"));
  $("#cover-drop").addEventListener("drop", (event) => {
    event.preventDefault();
    $("#cover-drop").classList.remove("dragging");
    const file = event.dataTransfer?.files[0];
    if (!file) return;
    const transfer = new DataTransfer();
    transfer.items.add(file);
    $("#cover-image").files = transfer.files;
    inspectCover(file);
  });
  $("#payload-text").addEventListener("input", (event) => {
    $("#text-count").textContent = `${event.target.value.length.toLocaleString()} / 16,000`;
  });
  $("#payload-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    $("#payload-file-name").textContent = file ? `${file.name} · ${formatBytes(file.size)}` : "Choose a file to encrypt";
  });
  $("#recover-image").addEventListener("change", (event) => {
    $("#recover-image-label").textContent = event.target.files[0]?.name || "Choose the encoded image";
  });
  $("#recover-shares").addEventListener("change", (event) => {
    const files = [...event.target.files];
    $("#recover-shares-label").textContent = files.length
      ? `${files.length} share${files.length === 1 ? "" : "s"} selected · ${files.map((file) => file.name).join(", ")}`
      : "Choose your share files";
  });
}

initialize();
fetch("/api/config", { cache: "no-store" })
  .then((response) => responseJson(response))
  .then((config) => {
    if (!config.payload_warning) return;
    $("#public-notice").classList.remove("hidden");
    $(".local-pill").lastChild.textContent = " Public demo";
    $(".button-caption").textContent = "Uploads are sent to the hosted service. Do not submit confidential content.";
  })
  .catch(() => {});
