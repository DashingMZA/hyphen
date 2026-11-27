// Share My Glue: settings window. No build step, no external resource.
// Every string that comes from Rust (machine names, messages) is shown through
// textContent or value only: names chosen by other machines are never markup.
"use strict";

(() => {
  const T = window.__TAURI__;

  // ---- Tauri bridge: the only place that names commands and their arguments. ----
  // Arguments are camelCase (Tauri's default mapping of the Rust parameter names).
  const invoke = (command, args) => T.core.invoke(command, args);
  const api = {
    getSettings: () => invoke("get_settings"),
    saveSettings: (form) => invoke("save_settings", { form }),
    listMembers: () => invoke("list_members"),
    setSharing: (id, enabled) => invoke("set_sharing", { id, enabled }),
    revoke: (id) => invoke("revoke", { id }),
    openPairing: () => invoke("open_pairing"),
    nearby: () => invoke("nearby"),
    // target: { kind: "nearby", index } | { kind: "address", text }
    join: (target, code) => invoke("join", { target, code }),
    leaveGroup: () => invoke("leave_group"),
    resetIdentity: () => invoke("reset_identity"),
    appInfo: () => invoke("app_info"),
  };
  const EVENT_PAGE = "smg://page";
  const EVENT_ETAT = "smg://etat";

  const SECTIONS = ["reglages", "machines", "ajouter", "rejoindre", "a-propos"];
  const NEARBY_EVERY_MS = 3000;

  const $ = (id) => document.getElementById(id);

  /** A rejected invoke as French text (commands reject with a String). */
  function errorText(e) {
    if (typeof e === "string") return e;
    if (e && typeof e.message === "string") return e.message;
    return "Erreur inattendue.";
  }

  /** kind: "info" | "ok" | "erreur"; empty text hides the banner. */
  function banner(id, text, kind) {
    const el = $(id);
    el.textContent = text || "";
    el.classList.remove("ok", "erreur");
    if (kind === "ok" || kind === "erreur") el.classList.add(kind);
    el.setAttribute("role", kind === "erreur" ? "alert" : "status");
    el.hidden = !text;
  }

  function el(tag, props, children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (k === "text") node.textContent = v;
        else if (k === "className") node.className = v;
        else if (k in node) node[k] = v;
        else node.setAttribute(k, v);
      }
    }
    for (const child of children || []) node.append(child);
    return node;
  }

  // ---- Navigation ----

  let current = null;
  const onShow = {};
  const onHide = {};

  function show(name) {
    if (!SECTIONS.includes(name)) name = "reglages";
    if (name === current) {
      if (onShow[name]) onShow[name]();
      return;
    }
    if (current && onHide[current]) onHide[current]();
    current = name;
    for (const s of SECTIONS) $(s).hidden = s !== name;
    for (const a of document.querySelectorAll("nav.sections a")) {
      if (a.getAttribute("href") === "#" + name) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    const title = $("titre-" + name);
    if (title) title.focus({ preventScroll: true });
    if (onShow[name]) onShow[name]();
  }

  function fromHash() {
    // Anchors are plain ASCII: anything else falls back to Réglages.
    show(location.hash.replace(/^#/, ""));
  }

  // ---- Réglages ----

  const FIELDS = [
    "deviceName", "port", "fileCapMib", "textExpiryEnabled", "textExpirySecs", "excludedApps",
    "fileTransfer", "autostart", "textOnly", "requireDirectPairing", "notifyReceived", "updatesEnabled",
  ];
  const CHECKBOXES = ["textExpiryEnabled", "autostart", "textOnly", "requireDirectPairing", "notifyReceived", "updatesEnabled"];
  let settingsLoaded = false;

  function clearFieldErrors() {
    for (const f of FIELDS) {
      const err = $("err-" + f);
      if (err) { err.textContent = ""; err.hidden = true; }
      const input = $(f);
      if (input) input.removeAttribute("aria-invalid");
    }
  }

  function showFieldErrors(errors) {
    const byField = new Map();
    for (const e of errors) {
      if (!byField.has(e.field)) byField.set(e.field, []);
      byField.get(e.field).push(e.message);
    }
    let first = null;
    for (const [field, messages] of byField) {
      const err = $("err-" + field);
      if (err) {
        err.textContent = messages.join("\n");
        err.hidden = false;
      }
      const input = field === "fileTransfer" ? $("fileTransfer-differe") : $(field);
      if (input) {
        input.setAttribute("aria-invalid", "true");
        if (!first) first = input;
      }
      if (!err) {
        // A field this page does not know: still shown, in the banner.
        banner("reglages-banniere", messages.join("\n"), "erreur");
      }
    }
    if (first) first.focus();
  }

  function fillSettings(v) {
    $("deviceName").value = v.deviceName;
    $("deviceName").readOnly = !v.nameEditable;
    $("deviceName-aide").hidden = v.nameEditable;
    $("port").value = String(v.port);
    $("fileCapMib").value = String(v.fileCapMib);
    $("textExpirySecs").value = String(v.textExpirySecs);
    $("excludedApps").value = (v.excludedApps || []).join("\n");
    for (const c of CHECKBOXES) $(c).checked = !!v[c];
    $("fileTransfer-differe").checked = v.fileTransfer !== "immediat";
    $("fileTransfer-immediat").checked = v.fileTransfer === "immediat";
    $("updatesEnabled").disabled = !!v.updatesLocked;
    $("updates-verrou").hidden = !v.updatesLocked;
    syncExpiry();
  }

  function syncExpiry() {
    $("textExpirySecs").disabled = !$("textExpiryEnabled").checked;
  }

  function readForm() {
    const form = {
      deviceName: $("deviceName").value.trim(),
      port: Number($("port").value),
      fileCapMib: Number($("fileCapMib").value),
      textExpirySecs: Number($("textExpirySecs").value),
      excludedApps: $("excludedApps").value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s !== ""),
      fileTransfer: $("fileTransfer-immediat").checked ? "immediat" : "differe",
    };
    for (const c of CHECKBOXES) form[c] = $(c).checked;
    return form;
  }

  async function loadSettings() {
    clearFieldErrors();
    try {
      fillSettings(await api.getSettings());
      settingsLoaded = true;
    } catch (e) {
      banner("reglages-banniere", errorText(e), "erreur");
    }
  }

  async function saveSettings(event) {
    event.preventDefault();
    banner("reglages-banniere", "");
    clearFieldErrors();
    if (!settingsLoaded) {
      banner("reglages-banniere", "Les réglages n'ont pas pu être lus : rouvrez la fenêtre.", "erreur");
      return;
    }
    const formEl = $("reglages-form");
    // min/max/required of the inputs are the client-side validation.
    if (!formEl.checkValidity()) {
      formEl.reportValidity();
      return;
    }
    const button = $("reglages-enregistrer");
    button.disabled = true;
    try {
      const result = await api.saveSettings(readForm());
      const errors = result.errors || [];
      if (errors.length > 0) {
        banner("reglages-banniere", "Réglages non enregistrés : corrigez les champs signalés.", "erreur");
        showFieldErrors(errors);
      } else if (result.message) {
        banner("reglages-banniere", result.message, "info");
      } else {
        banner("reglages-banniere", "Réglages enregistrés.", "ok");
      }
    } catch (e) {
      banner("reglages-banniere", errorText(e), "erreur");
    } finally {
      button.disabled = false;
    }
  }

  onShow.reglages = () => {
    banner("reglages-banniere", "");
    loadSettings();
  };

  // ---- Machines ----

  function memberRow(m) {
    const nameCell = el("td", { className: "nom" }, [
      el("span", { text: m.name }),
      el("span", { className: "court", text: m.short }),
    ]);
    if (m.introducerRevoked) {
      nameCell.append(el("span", { className: "alerte", text: "introduite par une machine révoquée : à vérifier" }));
    }
    let state;
    if (m.isSelf) state = "cette machine";
    else state = m.connected ? "connectée" : "déconnectée";

    const sharingCell = el("td");
    const actionCell = el("td");
    if (!m.isSelf) {
      const box = el("input", { type: "checkbox", checked: !!m.sharing });
      box.setAttribute("aria-label", "Partager le presse-papiers avec " + m.name);
      box.addEventListener("change", () => toggleSharing(m, box));
      sharingCell.append(box);
      const revoke = el("button", { type: "button", className: "danger", text: "Révoquer" });
      revoke.setAttribute("aria-label", "Révoquer " + m.name);
      revoke.addEventListener("click", () => revokeMember(m));
      actionCell.append(revoke);
    }
    return el("tr", null, [nameCell, el("td", { text: state }), sharingCell, actionCell]);
  }

  async function loadMembers() {
    try {
      const members = await api.listMembers();
      const others = members.filter((m) => !m.isSelf);
      $("machines-liste").replaceChildren(...members.map(memberRow));
      $("machines-table").hidden = others.length === 0;
      $("machines-vide").hidden = others.length > 0;
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
  }

  async function toggleSharing(m, box) {
    const wanted = box.checked;
    box.disabled = true;
    try {
      await api.setSharing(m.id, wanted);
      banner("machines-banniere", "");
    } catch (e) {
      box.checked = !wanted;
      banner("machines-banniere", errorText(e), "erreur");
    } finally {
      box.disabled = false;
    }
  }

  async function revokeMember(m) {
    if (!window.confirm("Révoquer " + m.name + " ? Elle ne pourra plus se connecter au groupe.")) return;
    try {
      await api.revoke(m.id);
      banner("machines-banniere", m.name + " a été révoquée.", "ok");
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
    loadMembers();
  }

  async function leaveGroup() {
    if (!window.confirm("Quitter le groupe ? Cette machine ne partagera plus le presse-papiers avec les autres.")) return;
    try {
      await api.leaveGroup();
      banner("machines-banniere", "Cette machine a quitté le groupe.", "ok");
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
    loadMembers();
  }

  async function resetIdentity() {
    if (!window.confirm("Créer une nouvelle identité ? Cette machine quittera le groupe, les autres ne la reconnaîtront plus et Share My Glue redémarrera.")) return;
    try {
      await api.resetIdentity();
      banner("machines-banniere", "Nouvelle identité créée : Share My Glue redémarre.", "ok");
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
  }

  onShow.machines = () => {
    banner("machines-banniere", "");
    loadMembers();
  };

  // ---- Ajouter une machine ----

  let pairingTimer = null;
  let pairingDeadline = 0;
  let knownMembers = null; // Set of ids before the code was shown

  function stopPairingTimer() {
    if (pairingTimer !== null) clearInterval(pairingTimer);
    pairingTimer = null;
  }

  function tickPairing() {
    const left = Math.max(0, Math.ceil((pairingDeadline - Date.now()) / 1000));
    if (left === 0) {
      stopPairingTimer();
      $("ajouter-code-bloc").hidden = true;
      $("ajouter-expire").hidden = false;
      $("nouveau-code").hidden = false;
      return;
    }
    const min = Math.floor(left / 60);
    const sec = String(left % 60).padStart(2, "0");
    $("ajouter-decompte").textContent = "Code valable encore " + min + " min " + sec + " s.";
  }

  async function startPairing() {
    stopPairingTimer();
    banner("ajouter-banniere", "");
    $("ajouter-expire").hidden = true;
    $("nouveau-code").hidden = true;
    $("ajouter-code-bloc").hidden = true;
    try {
      knownMembers = new Set((await api.listMembers()).map((m) => m.id));
    } catch (e) {
      knownMembers = null;
    }
    try {
      const p = await api.openPairing();
      if (current !== "ajouter") return;
      $("ajouter-code").textContent = p.code;
      pairingDeadline = Date.now() + p.expiresInSecs * 1000;
      $("ajouter-code-bloc").hidden = false;
      tickPairing();
      pairingTimer = setInterval(tickPairing, 1000);
    } catch (e) {
      banner("ajouter-banniere", errorText(e), "erreur");
      $("nouveau-code").hidden = false;
    }
  }

  async function checkNewMembers() {
    if (knownMembers === null) return;
    try {
      const members = await api.listMembers();
      const arrived = members.filter((m) => !m.isSelf && !knownMembers.has(m.id));
      for (const m of members) knownMembers.add(m.id);
      if (arrived.length > 0) {
        banner("ajouter-banniere", arrived.map((m) => m.name + " a rejoint le groupe.").join("\n"), "ok");
        // The code has been used: another machine needs a new one.
        stopPairingTimer();
        $("ajouter-code-bloc").hidden = true;
        $("nouveau-code").hidden = false;
      }
    } catch (e) {
      banner("ajouter-banniere", errorText(e), "erreur");
    }
  }

  onShow.ajouter = startPairing;
  onHide.ajouter = () => {
    stopPairingTimer();
    knownMembers = null;
  };

  // ---- Rejoindre un groupe ----

  let nearbyTimer = null;
  let nearbyKey = null; // "name\u0000addr" of the selected nearby machine

  function selectedTarget() {
    if ($("cible-adresse").checked) {
      return { kind: "address", text: $("adresse").value.trim() };
    }
    const radio = document.querySelector('input[name="cible"][data-index]:checked');
    if (radio) return { kind: "nearby", index: Number(radio.dataset.index) };
    return null;
  }

  function renderNearby(list) {
    const rows = list.map((p, i) => {
      const id = "proche-" + i;
      const key = p.name + "\u0000" + p.addr;
      const radio = el("input", { type: "radio", name: "cible", id, value: "proche" });
      radio.dataset.index = String(p.index);
      radio.checked = key === nearbyKey;
      radio.addEventListener("change", () => { nearbyKey = key; });
      const label = el("label", { className: "en-ligne", text: p.name + " (" + p.addr + ")" });
      label.htmlFor = id;
      return el("div", null, [radio, label]);
    });
    $("proches-liste").replaceChildren(...rows);
    $("proches-vide").textContent = list.length === 0
      ? "Aucune machine proche détectée pour l'instant. Vous pouvez saisir son adresse."
      : "";
    $("proches-vide").hidden = list.length > 0;
  }

  async function refreshNearby() {
    try {
      renderNearby(await api.nearby());
    } catch (e) {
      banner("rejoindre-banniere", errorText(e), "erreur");
    }
  }

  async function join(event) {
    event.preventDefault();
    banner("rejoindre-banniere", "");
    const target = selectedTarget();
    if (target === null) {
      banner("rejoindre-banniere", "Choisissez une machine proche ou saisissez une adresse.", "erreur");
      return;
    }
    if (target.kind === "address" && target.text === "") {
      banner("rejoindre-banniere", "Saisissez l'adresse de l'autre machine.", "erreur");
      $("adresse").focus();
      return;
    }
    const code = $("code").value.replace(/\s+/g, "");
    if (!/^[0-9]{6}$/.test(code)) {
      banner("rejoindre-banniere", "Le code compte 6 chiffres.", "erreur");
      $("code").focus();
      return;
    }
    const button = $("rejoindre-bouton");
    button.disabled = true;
    banner("rejoindre-banniere", "Connexion en cours…", "info");
    try {
      await api.join(target, code);
      $("code").value = "";
      banner("rejoindre-banniere", "Cette machine a rejoint le groupe.", "ok");
    } catch (e) {
      banner("rejoindre-banniere", errorText(e), "erreur");
    } finally {
      button.disabled = false;
    }
  }

  onShow.rejoindre = () => {
    if (nearbyTimer === null) {
      refreshNearby();
      nearbyTimer = setInterval(refreshNearby, NEARBY_EVERY_MS);
    }
  };
  onHide.rejoindre = () => {
    if (nearbyTimer !== null) clearInterval(nearbyTimer);
    nearbyTimer = null;
  };

  // ---- À propos ----

  onShow["a-propos"] = async () => {
    try {
      const info = await api.appInfo();
      $("version").textContent = info.version;
      $("etat-mise-a-jour").textContent = info.updateStatus;
      banner("a-propos-banniere", "");
    } catch (e) {
      banner("a-propos-banniere", errorText(e), "erreur");
    }
  };

  // ---- Start ----

  function onEtat() {
    if (current === "machines") loadMembers();
    else if (current === "ajouter") checkNewMembers();
  }

  function start() {
    if (!T || !T.core || !T.event) {
      $("sans-tauri").hidden = false;
      return;
    }
    $("reglages-form").addEventListener("submit", saveSettings);
    $("textExpiryEnabled").addEventListener("change", syncExpiry);
    $("quitter-groupe").addEventListener("click", leaveGroup);
    $("nouvelle-identite").addEventListener("click", resetIdentity);
    $("nouveau-code").addEventListener("click", startPairing);
    $("rejoindre-form").addEventListener("submit", join);
    $("adresse").addEventListener("input", () => {
      $("cible-adresse").checked = true;
      nearbyKey = null;
    });
    $("cible-adresse").addEventListener("change", () => { nearbyKey = null; });
    window.addEventListener("hashchange", fromHash);

    T.event.listen(EVENT_PAGE, (event) => {
      const anchor = String(event.payload);
      if ("#" + anchor === location.hash) show(anchor);
      else location.hash = anchor;
    }).catch((e) => banner("reglages-banniere", errorText(e), "erreur"));
    T.event.listen(EVENT_ETAT, onEtat).catch((e) => banner("machines-banniere", errorText(e), "erreur"));
    fromHash();
  }

  start();
})();
