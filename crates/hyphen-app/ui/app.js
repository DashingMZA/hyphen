// Hyphen: settings window. No build step, no external resource.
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
    // { banners: [{ kind, error, text }], pending: [{ id, text, approve: [device] }],
    //   hidden: { text, approve: [device] } | null }, device: { id, short, name, confirm }
    groupState: () => invoke("group_state"),
    approveSigner: (id) => invoke("approve_signer", { id }),
    openPairing: () => invoke("open_pairing"),
    nearby: () => invoke("nearby"),
    // target: { kind: "nearby", index, id } | { kind: "address", text }
    join: (target, code) => invoke("join", { target, code }),
    leaveGroup: () => invoke("leave_group"),
    // The confirmation of "New identity" (Hyphen words it for the group):
    // { confirm, retire }.
    identityRotationInfo: () => invoke("identity_rotation_info"),
    // Retires the old identity first when it can. question: what was confirmed
    // ({ retire, group }: for that group only).
    // Answers { banner } once done, or { again: { confirm, retire } } when the
    // retirement confirmed is no longer possible (nothing done: ask again).
    resetIdentity: (question) =>
      invoke("reset_identity", { retire: question.retire, group: question.group }),
    oldGroupClosed: () => invoke("old_group_closed"),
    appInfo: () => invoke("app_info"),
    // { language, texts: { "ui-…": text with {name} placeholders },
    //   languages: [{ tag, name }] }
    uiStrings: () => invoke("ui_strings"),
    // Gives the window the zoom of the setting; answers the factor applied. dpr: what the
    // page measures with no zoom applied (see applyZoom).
    setZoom: (dpr) => invoke("set_zoom", { dpr }),
    // The warning to show while a connected network has the Public profile, else null:
    // { text, ids }, ids being the identities of the networks it names.
    networkWarning: () => invoke("network_warning"),
    // ids: those of the warning the user clicked on, handed back as they were shown.
    // After a permission request of Windows: "done" | "declined" | "failed" | "changed".
    makeNetworkPrivate: (ids) => invoke("make_network_private", { ids }),
    openNetworkSettings: () => invoke("open_network_settings"),
  };
  const EVENT_PAGE = "hyphen://page";
  const EVENT_ETAT = "hyphen://etat";
  // The settings in use were replaced (a resume read the repaired config.toml).
  const EVENT_REGLAGES = "hyphen://reglages";
  // A Hyphen 0.1.x machine tried to pair (payload: the text to show).
  const EVENT_ANCIENNE_VERSION = "hyphen://ancienne-version";
  // The language changed: the texts are read again.
  const EVENT_LANGUE = "hyphen://langue";

  const SECTIONS = ["reglages", "machines", "ajouter", "rejoindre", "a-propos"];
  const NEARBY_EVERY_MS = 3000;
  // Hyphen reports no event when some states of the group end (the group is saved
  // again): they are read again while the window is open (closing it destroys it,
  // and this timer with it).
  const GROUP_EVERY_MS = 3000;
  // The group is drawn as a map up to this many other machines (the places
  // `.place-1` … in app.css, the lines below), as a list beyond. Each line runs from
  // the middle of the map (this machine) to its place, in the 1000 × 480 box of the
  // page's SVG.
  const MAP_LINKS = [
    "M500 240 C 360 240, 290 101, 150 101",
    "M500 240 C 640 240, 710 101, 850 101",
    "M500 240 C 360 240, 290 379, 150 379",
    "M500 240 C 640 240, 710 379, 850 379",
  ];
  const MAP_MAX_OTHERS = MAP_LINKS.length;

  const $ = (id) => document.getElementById(id);

  // ---- Texts: all of them come from Hyphen, in its current language. ----

  let texts = {};
  let languages = [];
  // Settled once the first texts are read (or could not be): pages are drawn
  // after it.
  let textsRead = Promise.resolve();

  /**
   * The text `key`, its {name} placeholders filled from `values`. One pass: a
   * value that looks like a placeholder is not filled in turn.
   */
  function t(key, values) {
    const text = Object.hasOwn(texts, key) ? texts[key] : key;
    if (!values) return text;
    return text.replace(/\{([a-z_]+)\}/g, (all, name) =>
      Object.hasOwn(values, name) ? String(values[name]) : all);
  }

  /** The language list, its selected value kept. */
  function fillLanguages() {
    const select = $("language");
    const chosen = select.value;
    select.replaceChildren(
      el("option", { value: "", text: t("ui-language-system") }),
      ...languages.map((l) => el("option", { value: l.tag, text: l.name })));
    select.value = chosen;
  }

  function applyTexts() {
    for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
    for (const node of document.querySelectorAll("[data-i18n-label]")) {
      node.setAttribute("aria-label", t(node.dataset.i18nLabel));
    }
    for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
      node.placeholder = t(node.dataset.i18nPlaceholder);
    }
    fillLanguages();
  }

  let textsAsked = 0;
  let latestTexts = null;

  /**
   * Answers can come back out of order (a save and the language event both read
   * the texts): only the newest read is applied. An overtaken one, failed or not,
   * ends with the newest, so its caller goes on once the texts in use are in.
   */
  function loadTexts() {
    latestTexts = readTexts(++textsAsked);
    return latestTexts;
  }

  async function readTexts(asked) {
    let strings;
    try {
      strings = await api.uiStrings();
    } catch (e) {
      if (asked === textsAsked) throw e;
    }
    if (asked !== textsAsked) return latestTexts;
    texts = strings.texts;
    languages = strings.languages;
    document.documentElement.lang = strings.language;
    applyTexts();
  }

  /** A rejected invoke as text (commands reject with a String or a message). */
  function errorText(e) {
    if (typeof e === "string") return e;
    if (e && typeof e.message === "string") return e.message;
    return t("ui-unexpected-error");
  }

  /**
   * kind: "info" | "ok" | "erreur"; empty text hides the banner. The visible banner
   * is not live: the text is announced through one of two fixed live regions
   * (polite for information, assertive for errors).
   */
  function banner(id, text, kind) {
    const box = $(id);
    box.textContent = text || "";
    box.classList.remove("ok", "erreur");
    if (kind === "ok" || kind === "erreur") box.classList.add(kind);
    box.hidden = !text;
    const polite = $("annonce-polie");
    const urgent = $("annonce-urgente");
    polite.textContent = "";
    urgent.textContent = "";
    if (text) (kind === "erreur" ? urgent : polite).textContent = text;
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

  /**
   * Something read from Hyphen again and again. One read at a time: whatever is
   * asked while it is under way (events can come by the hundred) makes it read
   * once more afterwards, so an older answer never replaces a newer one.
   * `render(value)` runs only when the value changed since it was last shown (a
   * control keeps the focus, a click is not lost). `forget()` makes the next
   * answer shown again: a control then holds what the user did, which Hyphen may
   * not have done.
   */
  function live(read, render) {
    let shown = null;
    let running = null;
    let again = false;
    async function run() {
      try {
        do {
          again = false;
          const value = await read();
          const signature = JSON.stringify(value);
          if (signature !== shown) {
            render(value);
            shown = signature;
          }
        } while (again);
      } finally {
        running = null;
      }
    }
    return {
      refresh() {
        // Started after `running` is set, so that `run` can clear it.
        if (running === null) running = Promise.resolve().then(run);
        else again = true;
        return running;
      },
      forget() { shown = null; },
    };
  }

  /**
   * `redraw` replaces what is in `scope`. A focused control with a `data-key`
   * gives the focus to the new control of the same key, else to `fallback`.
   */
  function keepingFocus(scope, fallback, redraw) {
    const focused = document.activeElement;
    const key = focused && scope.contains(focused) ? focused.dataset.key : undefined;
    redraw();
    if (key === undefined) return;
    const again = Array.from(scope.querySelectorAll("[data-key]")).find((n) => n.dataset.key === key);
    (again || fallback).focus({ preventScroll: true });
  }

  // ---- Navigation ----

  let current = null;
  const onShow = {};
  const onHide = {};

  // ---- Public network profile ----

  // The pages where this machine must be reached by another, or reach one.
  const NETWORK_PAGES = ["ajouter", "rejoindre"];
  // The warning Hyphen wrote, null when there is none, undefined until Windows has
  // answered. Kept between pages: shown on those above only.
  let networkText;
  // The identities of the networks that warning names (see api.networkWarning).
  let networkIds = [];

  // What the screen reader was last told (null: nothing, or the warning was withdrawn).
  let networkAnnounced = null;

  /**
   * The warning comes from a read that ends after the page was drawn, outside any live
   * region and behind the focused title: a screen reader would pass it by. It is told
   * through the polite region once, when it appears or changes, not at each poll. The
   * page handlers clear that region as the page opens (banner()): the telling comes
   * after them.
   */
  function announceNetwork(text) {
    if (text === networkAnnounced) return;
    networkAnnounced = text;
    if (text === null) return;
    setTimeout(() => {
      if (networkAnnounced !== text) return;
      const polite = $("annonce-polie");
      polite.textContent = "";
      polite.textContent = text;
    }, 0);
  }

  /** Without the warning, a line of help and the button to the Windows settings take its place. */
  function showNetworkWarning() {
    const box = $("reseau-public");
    const onPage = NETWORK_PAGES.includes(current);
    const shown = typeof networkText === "string" && onPage;
    $("reseau-public-texte").textContent = shown ? networkText : "";
    box.hidden = !shown;
    $("reseau-aide").hidden = !onPage || networkText === undefined || shown;
    announceNetwork(shown ? networkText : null);
  }

  const networkShown = live(api.networkWarning, (warning) => {
    networkText = warning ? warning.text : null;
    networkIds = warning ? warning.ids : [];
    showNetworkWarning();
  });

  /** The profile is changed in Windows' settings: asked again while it is shown. */
  async function refreshNetwork() {
    if (!NETWORK_PAGES.includes(current)) return;
    try {
      await networkShown.refresh();
    } catch (e) {
      // Left as it is: asked again at the next poll.
    }
  }

  /**
   * The buttons of the warning. The first one asks Windows for a permission, which
   * can wait for the user: both are off meanwhile, so it is asked once. What came
   * of it is said on the page the warning is shown on.
   */
  async function makeNetworkPrivate() {
    const buttons = [$("reseau-prive"), $("reseau-parametres")];
    const page = current;
    for (const b of buttons) b.disabled = true;
    try {
      // The networks the warning shows now: what the user clicked on.
      const outcome = await api.makeNetworkPrivate(networkIds);
      if (outcome === "done") banner(page + "-banniere", t("ui-network-private-done"), "ok");
      else if (outcome === "declined") banner(page + "-banniere", t("ui-network-private-declined"), "info");
      else if (outcome === "changed") banner(page + "-banniere", t("ui-network-private-changed"), "info");
      else banner(page + "-banniere", t("ui-network-private-failed"), "erreur");
    } catch (e) {
      banner(page + "-banniere", errorText(e), "erreur");
    } finally {
      for (const b of buttons) b.disabled = false;
    }
    // The warning goes as soon as Windows says so, not at the next poll.
    networkShown.forget();
    await refreshNetwork();
  }

  async function openNetworkSettings() {
    try {
      await api.openNetworkSettings();
    } catch (e) {
      banner(current + "-banniere", errorText(e), "erreur");
    }
  }

  $("reseau-prive").addEventListener("click", makeNetworkPrivate);
  $("reseau-parametres").addEventListener("click", openNetworkSettings);
  $("reseau-parametres-aide").addEventListener("click", openNetworkSettings);

  function show(name) {
    if (!SECTIONS.includes(name)) name = "reglages";
    if (name === current) {
      // Shown again (hyphen://page on the open window): each page decides what to redo.
      if (onShow[name]) onShow[name](true);
      return;
    }
    if (current && onHide[current]) onHide[current]();
    current = name;
    for (const s of SECTIONS) $(s).hidden = s !== name;
    showNetworkWarning();
    refreshNetwork();
    for (const a of document.querySelectorAll("nav.sections a")) {
      if (a.getAttribute("href") === "#" + name) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    const title = $("titre-" + name);
    if (title) title.focus({ preventScroll: true });
    if (onShow[name]) onShow[name](false);
  }

  function fromHash() {
    // Anchors are plain ASCII: anything else falls back to the settings page.
    show(location.hash.replace(/^#/, ""));
  }

  // ---- Zoom ----

  // The factor the window was last given: what the page measures (devicePixelRatio)
  // includes it, and Hyphen needs the measure without it.
  let zoomFactor = 1;

  /**
   * Asks Hyphen to give the window the zoom of the setting. Hyphen knows the setting
   * and the scale the window system reports; the page knows the scale it is drawn at.
   * Where they differ, the zoom takes the difference away. Asked at start and after a
   * save; a failure leaves the window at the size the system gives it.
   */
  async function applyZoom() {
    try {
      zoomFactor = await api.setZoom(window.devicePixelRatio / zoomFactor);
    } catch (e) {
      // Nothing to tell: the window is just not zoomed.
    }
  }

  // ---- Settings ----

  const FIELDS = [
    "deviceName", "port", "zoomPercent", "fileCapMib", "largeFiles", "textExpiryEnabled", "textExpirySecs",
    "excludedApps", "fileTransfer", "autostart", "textOnly", "requireDirectPairing", "notifyReceived",
    "updatesEnabled", "language",
  ];
  const CHECKBOXES = ["largeFiles", "textExpiryEnabled", "autostart", "textOnly", "requireDirectPairing", "notifyReceived", "updatesEnabled"];
  let settingsLoaded = false;
  // Counts the loads of the form: a save checks that the form it read is current.
  let settingsGeneration = 0;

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
    }
    if (first) first.focus();
  }

  function fillSettings(v) {
    $("language").value = v.language;
    $("deviceName").value = v.deviceName;
    $("deviceName").readOnly = !v.nameEditable;
    $("deviceName-aide").hidden = v.nameEditable;
    $("port").value = String(v.port);
    $("zoomPercent").value = String(v.zoomPercent);
    $("fileCapMib").value = String(v.fileCapMib);
    $("textExpirySecs").value = String(v.textExpirySecs);
    $("excludedApps").value = (v.excludedApps || []).join("\n");
    for (const c of CHECKBOXES) $(c).checked = !!v[c];
    $("fileTransfer-differe").checked = v.fileTransfer !== "immediat";
    $("fileTransfer-immediat").checked = v.fileTransfer === "immediat";
    $("updatesEnabled").disabled = !!v.updatesLocked;
    $("updates-verrou").hidden = !v.updatesLocked;
    $("largeFiles").disabled = !!v.largeFilesLocked;
    $("large-files-verrou").hidden = !v.largeFilesLocked;
    syncExpiry();
  }

  function syncExpiry() {
    $("textExpirySecs").disabled = !$("textExpiryEnabled").checked;
  }

  function readForm() {
    const form = {
      deviceName: $("deviceName").value.trim(),
      port: Number($("port").value),
      zoomPercent: Number($("zoomPercent").value),
      fileCapMib: Number($("fileCapMib").value),
      textExpirySecs: Number($("textExpirySecs").value),
      excludedApps: $("excludedApps").value.split(/\r?\n/).map((s) => s.trim()).filter((s) => s !== ""),
      fileTransfer: $("fileTransfer-immediat").checked ? "immediat" : "differe",
      language: $("language").value,
    };
    for (const c of CHECKBOXES) form[c] = $(c).checked;
    return form;
  }

  async function loadSettings() {
    clearFieldErrors();
    try {
      // The language list must hold its options before one is selected.
      await textsRead;
      fillSettings(await api.getSettings());
      settingsGeneration += 1;
      settingsLoaded = true;
    } catch (e) {
      banner("reglages-banniere", errorText(e), "erreur");
    }
  }

  /** "Require direct pairing" as Hyphen now uses it (after a refused save). */
  async function showStrictInUse() {
    try {
      $("requireDirectPairing").checked = !!(await api.getSettings()).requireDirectPairing;
    } catch (e) {
      // Left as it is: the banner says the save failed.
    }
  }

  async function saveSettings(event) {
    event.preventDefault();
    banner("reglages-banniere", "");
    clearFieldErrors();
    if (!settingsLoaded) {
      banner("reglages-banniere", t("ui-settings-not-loaded"), "erreur");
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
      const generation = settingsGeneration;
      const form = readForm();
      if (!form.requireDirectPairing) {
        // Turning the option off applies every waiting change here. Read now:
        // changes may have arrived since the page was shown.
        const group = await api.groupState();
        // config.toml read again meanwhile: the form shows it now; never saved over.
        if (generation !== settingsGeneration || !settingsLoaded) {
          banner("reglages-banniere", t("ui-settings-reloaded-check"), "info");
          return;
        }
        if (group.strictOffConfirm && !window.confirm(group.strictOffConfirm)) {
          $("requireDirectPairing").checked = true;
          return;
        }
      }
      const result = await api.saveSettings(form);
      // The language may have changed: the texts first, then everything shown
      // with them.
      await reloadTexts();
      // The zoom may have changed.
      await applyZoom();
      // The direct pairing option changes what waits and what can be saved.
      refreshStates();
      const errors = result.errors || [];
      if (errors.length > 0) {
        // Every message also in the banner (one announcement; unknown fields still shown).
        const lines = [t("ui-settings-invalid")];
        for (const e of errors) lines.push(e.message);
        banner("reglages-banniere", lines.join("\n"), "erreur");
        showFieldErrors(errors);
      } else if (result.message && !result.restart) {
        // Refused (a rotation waits, a full log...): the option as Hyphen uses it.
        banner("reglages-banniere", result.message, "info");
        await showStrictInUse();
      } else if (result.message) {
        banner("reglages-banniere", result.message, "info");
      } else if (result.restart) {
        banner("reglages-banniere", t("ui-settings-restart"), "info");
      } else {
        banner("reglages-banniere", t("ui-settings-saved"), "ok");
      }
    } catch (e) {
      banner("reglages-banniere", errorText(e), "erreur");
    } finally {
      button.disabled = false;
    }
  }

  onShow.reglages = (again) => {
    // Shown again: keep what the user is typing.
    if (again) return;
    banner("reglages-banniere", "");
    loadSettings();
  };

  // ---- Machines ----

  /** A copy of an icon the page draws once (a <template> of index.html). */
  function icon(template) {
    return $(template).content.firstElementChild.cloneNode(true);
  }

  /**
   * One machine of the group: a node of the map, or a card of the list. `place`
   * (1 …) is where it sits around this machine, which is in the middle.
   */
  function memberRows(m, place) {
    let state;
    if (m.isSelf) state = t("ui-this-machine");
    else state = m.connected ? t("ui-connected") : t("ui-disconnected");
    if (m.paused) state = t("ui-sharing-paused", { state });

    const classes = ["noeud"];
    if (m.isSelf) classes.push("moi");
    else {
      classes.push("place-" + place);
      if (!m.connected) classes.push("hors");
      else if (m.paused) classes.push("pause");
    }
    // The dot is not the only sign of the state: it is written next to it.
    const status = el("p", { className: "etat" }, m.isSelf ? [state] : [el("span", { className: "voyant" }), state]);
    // The short id tells apart machines that chose the same name.
    const who = el("div", null, [
      el("p", { className: "nom", text: m.name }),
      status,
      el("span", { className: "court", text: m.short }),
    ]);
    if (m.introducerRevoked) {
      who.append(el("span", { className: "alerte", text: t("ui-introducer-revoked") }));
    }
    const head = el("div", { className: "tete" }, [el("span", { className: "pic" }, [icon("modele-machine")]), who]);
    const node = el("li", { className: classes.join(" ") }, [head]);

    if (!m.isSelf) {
      const id = "partage-" + m.id;
      const box = el("input", { type: "checkbox", id, checked: !!m.sharing });
      box.setAttribute("role", "switch");
      box.setAttribute("aria-label", t("ui-share-with", { name: m.name }));
      box.dataset.key = "partage:" + m.id;
      box.addEventListener("change", () => toggleSharing(m, box));
      const label = el("label", { text: t("ui-share") });
      label.htmlFor = id;
      node.append(el("div", { className: "partage" }, [label, box]));
      if (m.pausedText) {
        // The switch can be on while nothing is shared: said right under it.
        const why = el("p", { className: "suspendu", id: "suspendu-" + m.id, text: m.pausedText });
        box.setAttribute("aria-describedby", why.id);
        node.append(why);
      }
      if (m.revocable) {
        const revoke = el("button", { type: "button", className: "revoquer", text: t("ui-revoke") });
        revoke.setAttribute("aria-label", t("ui-revoke-name", { name: m.name }));
        revoke.dataset.key = "revoquer:" + m.id;
        revoke.addEventListener("click", () => revokeMember(m));
        node.append(revoke);
      }
    }
    return [node];
  }

  /** The free place of the map: a way to the page that adds a machine. */
  function addNode(place) {
    const link = el("a", { href: "#ajouter" }, [icon("modele-plus"), el("span", { text: t("ui-page-add") })]);
    // Redrawn with the list: the keyboard focus on it comes back to the new link.
    link.dataset.key = "ajouter";
    return el("li", { className: "noeud vide place-" + place }, [link]);
  }

  /** One line of dashes from this machine to each other one (none in the list). */
  function drawLinks(others, asMap) {
    const svg = $("machines-liens");
    svg.replaceChildren();
    if (!asMap) return;
    others.forEach((m, i) => {
      // The namespace of the page's own <svg>: no URL written here.
      const line = document.createElementNS(svg.namespaceURI, "path");
      line.setAttribute("d", MAP_LINKS[i]);
      // The dashes run only while the clipboard can pass: connected, shared, not paused.
      let kind = "lien-actif";
      if (!m.connected) kind = "lien-coupe";
      else if (m.paused) kind = "lien-pause";
      else if (!m.sharing) kind = "lien-arret";
      line.setAttribute("class", kind);
      svg.append(line);
    });
  }

  // What the pages show depends on whether this machine has a group (also one it
  // is alone in) and on how many other machines the list holds.
  let inGroup = false;
  let otherMachines = 0;

  function showMembership() {
    $("quitter-groupe").hidden = !inGroup;
    $("machines-vide").textContent = inGroup ? t("ui-alone-in-group") : t("ui-not-in-group");
    $("machines-vide").hidden = otherMachines > 0;
    // A machine with a group cannot join another: said before anything is typed.
    $("rejoindre-deja").hidden = !inGroup;
    $("rejoindre-form").hidden = inGroup;
  }

  function renderMembers(members) {
    const others = members.filter((m) => !m.isSelf);
    // This machine first: it is the middle of the map.
    const ordered = [...members.filter((m) => m.isSelf), ...others];
    const asMap = others.length <= MAP_MAX_OTHERS;
    let place = 0;
    const nodes = ordered.flatMap((m) => memberRows(m, m.isSelf ? 0 : ++place));
    if (asMap && others.length < MAP_MAX_OTHERS) nodes.push(addNode(others.length + 1));
    keepingFocus($("machines-liste"), $("titre-machines"), () => {
      $("machines-liste").replaceChildren(...nodes);
      drawLinks(others, asMap);
    });
    $("machines-carte").classList.toggle("en-carte", asMap);
    $("machines-carte").hidden = others.length === 0;
    otherMachines = others.length;
    showMembership();
    // Other machines, none revocable: a group of two. Says what to do instead.
    $("machines-deux").hidden = others.length === 0 || others.some((m) => m.revocable);
  }

  const membersShown = live(api.listMembers, renderMembers);

  async function loadMembers() {
    try {
      await membersShown.refresh();
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
  }

  // ---- The states of the group (every page) and the pending changes ----

  async function approve(device, button) {
    if (!window.confirm(device.confirm)) return;
    button.disabled = true;
    try {
      await api.approveSigner(device.id);
      banner("machines-banniere", t("ui-approved", { name: device.name }), "ok");
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
    // The answer may be far above the button in a long list.
    $("machines-banniere").scrollIntoView({ block: "nearest" });
    // Shown again even if nothing changed: the button is enabled again.
    groupShown.forget();
    refreshStates();
    loadMembers();
  }

  /** A device to approve; `scope` tells apart its buttons across redraws. */
  function approvalItem(device, scope) {
    const button = el("button", { type: "button", text: t("ui-approve") });
    button.setAttribute("aria-label", t("ui-approve-name", { name: device.name, short: device.short }));
    button.dataset.key = scope + ":" + device.id;
    button.addEventListener("click", () => approve(device, button));
    // The short id tells apart machines that chose the same name.
    const who = el("span", { className: "nom" }, [
      el("span", { text: device.name }),
      el("span", { className: "court", text: device.short }),
    ]);
    return el("li", null, [who, button]);
  }

  function pendingItem(change) {
    return el("li", null, [
      el("p", { text: change.text }),
      el("ul", { className: "approbations" }, change.approve.map((d) => approvalItem(d, change.id))),
    ]);
  }

  /** The banners are not announced again: the notifications of Hyphen say it. */
  function renderGroup(group) {
    inGroup = group.inGroup;
    showMembership();
    $("bannieres-groupe").replaceChildren(...group.banners.map((b) =>
      el("p", { className: b.error ? "banner erreur" : "banner", text: b.text })));
    const hidden = group.hidden;
    keepingFocus($("attente"), $("titre-machines"), () => {
      $("attente-liste").replaceChildren(...group.pending.map(pendingItem));
      $("attente-reste").textContent = hidden ? hidden.text : "";
      $("attente-reste").hidden = !hidden;
      $("attente-autres").replaceChildren(
        ...(hidden ? hidden.approve : []).map((d) => approvalItem(d, "reste")));
      $("attente").hidden = group.pending.length === 0;
    });
  }

  const groupShown = live(api.groupState, renderGroup);

  async function refreshGroup() {
    try {
      await groupShown.refresh();
    } catch (e) {
      // Left as it is: asked again at the next poll.
    }
  }

  function pollGroup() {
    refreshGroup();
    refreshNetwork();
    // A pause begins and ends with these states.
    if (current === "machines") loadMembers();
  }

  /** What every page shows about the group. */
  function refreshStates() {
    refreshGroup();
    refreshOldGroup();
  }

  async function toggleSharing(m, box) {
    const wanted = box.checked;
    box.disabled = true;
    try {
      if (wanted) {
        // Switching sharing on approves the machine. Read now: changes may wait
        // for it since the row was shown.
        const now = (await api.listMembers()).find((x) => x.id === m.id);
        if (now && now.approveConfirm && !window.confirm(now.approveConfirm)) {
          box.checked = false;
          return;
        }
      }
      await api.setSharing(m.id, wanted);
      banner("machines-banniere", "");
    } catch (e) {
      box.checked = !wanted;
      banner("machines-banniere", errorText(e), "erreur");
    } finally {
      box.disabled = false;
      // What Hyphen did, whatever it answered: the switch of a paused machine
      // stays on, and switching sharing on approves the machine.
      membersShown.forget();
      loadMembers();
      refreshGroup();
    }
  }

  async function revokeMember(m) {
    if (!window.confirm(t("ui-revoke-confirm", { name: m.name }))) return;
    try {
      await api.revoke(m.id);
      banner("machines-banniere", t("ui-revoked", { name: m.name }), "ok");
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
    loadMembers();
    refreshGroup();
  }

  async function leaveGroup() {
    if (!window.confirm(t("ui-leave-confirm"))) return;
    try {
      await api.leaveGroup();
      banner("machines-banniere", t("ui-left-group"), "ok");
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    }
    loadMembers();
    refreshStates();
  }

  // The old identity is retired first: this can take a few seconds (Hyphen waits
  // for another machine to confirm), and runs once at a time.
  let rotating = false;

  async function resetIdentity() {
    if (rotating) return;
    rotating = true;
    const button = $("nouvelle-identite");
    button.disabled = true;
    try {
      // Read at the click: whether the old identity can be retired now, and how.
      let question = await api.identityRotationInfo();
      for (;;) {
        if (!window.confirm(question.confirm)) return;
        banner("machines-banniere", t("ui-rotating"), "info");
        const answer = await api.resetIdentity(question);
        if (answer.again) {
          // Nothing was done: the retirement confirmed is no longer possible.
          banner("machines-banniere", "");
          question = answer.again;
          continue;
        }
        banner("machines-banniere", answer.banner, "ok");
        return;
      }
    } catch (e) {
      banner("machines-banniere", errorText(e), "erreur");
    } finally {
      rotating = false;
      button.disabled = false;
    }
  }

  onShow.machines = () => {
    banner("machines-banniere", "");
    loadMembers();
    refreshGroup();
  };

  // ---- Ajouter une machine ----

  let pairingTimer = null;
  let pairingDeadline = 0;
  let pairingTotal = 1; // seconds a code lasts: the ring of the dial empties over it
  let pairingGeneration = 0; // bumped by every start and by leaving the page
  let knownMembers = null; // Set of ids before the code was shown

  function stopPairingTimer() {
    if (pairingTimer !== null) clearInterval(pairingTimer);
    pairingTimer = null;
  }

  /** Hides and forgets the shown code (expired, used, or page left). */
  function clearCode() {
    stopPairingTimer();
    $("ajouter-code").textContent = "";
    $("ajouter-decompte").textContent = "";
    $("ajouter-code-bloc").hidden = true;
    $("ajouter-aide").hidden = true;
    $("ajouter-cadran").classList.remove("actif");
    $("ajouter-cadran").style.setProperty("--p", "0");
  }

  /** No code: the button that asks for one. */
  function offerCode() {
    $("nouveau-code").hidden = false;
  }

  function tickPairing() {
    const left = Math.max(0, Math.ceil((pairingDeadline - Date.now()) / 1000));
    if (left === 0) {
      clearCode();
      $("ajouter-expire").hidden = false;
      offerCode();
      return;
    }
    const min = Math.floor(left / 60);
    const sec = String(left % 60).padStart(2, "0");
    $("ajouter-decompte").textContent = t("ui-code-countdown", { minutes: min, seconds: sec });
    $("ajouter-cadran").style.setProperty("--p", String(left / pairingTotal));
  }

  async function startPairing() {
    const generation = ++pairingGeneration;
    const stale = () => generation !== pairingGeneration || current !== "ajouter";
    clearCode();
    banner("ajouter-banniere", "");
    $("ajouter-expire").hidden = true;
    $("nouveau-code").hidden = true;
    let known;
    try {
      known = new Set((await api.listMembers()).map((m) => m.id));
    } catch (e) {
      if (stale()) return;
      // Arrivals are still detected (every member then looks new once).
      known = new Set();
      banner("ajouter-banniere", errorText(e), "erreur");
    }
    if (stale()) return;
    knownMembers = known;
    try {
      const p = await api.openPairing();
      // A group may have just been created: the old group and a damaged file are
      // forgotten.
      refreshStates();
      if (stale()) return;
      // In two groups of three: easier to read out and to type (spaces are ignored).
      $("ajouter-code").textContent = String(p.code).replace(/(\d{3})(?=\d)/, "$1 ");
      pairingTotal = Math.max(1, p.expiresInSecs);
      pairingDeadline = Date.now() + p.expiresInSecs * 1000;
      $("ajouter-code-bloc").hidden = false;
      $("ajouter-aide").hidden = false;
      $("ajouter-cadran").classList.add("actif");
      tickPairing();
      stopPairingTimer();
      pairingTimer = setInterval(tickPairing, 1000);
    } catch (e) {
      if (stale()) return;
      banner("ajouter-banniere", errorText(e), "erreur");
      offerCode();
    }
  }

  async function checkNewMembers() {
    if (knownMembers === null) return;
    try {
      const members = await api.listMembers();
      if (knownMembers === null || current !== "ajouter") return;
      const arrived = members.filter((m) => !m.isSelf && !knownMembers.has(m.id));
      for (const m of members) knownMembers.add(m.id);
      if (arrived.length > 0) {
        banner("ajouter-banniere", arrived.map((m) => t("ui-member-joined", { name: m.name })).join("\n"), "ok");
        // The code has been used: another machine needs a new one.
        clearCode();
        offerCode();
      }
    } catch (e) {
      banner("ajouter-banniere", errorText(e), "erreur");
    }
  }

  onShow.ajouter = (again) => {
    // Shown again while a code is still counting down: keep that code.
    if (again && pairingTimer !== null) return;
    // Nothing is asked of Hyphen yet: a pairing creates a group when there is
    // none, and a machine with a group cannot join another.
    banner("ajouter-banniere", "");
    $("ajouter-expire").hidden = true;
    offerCode();
  };
  onHide.ajouter = () => {
    pairingGeneration++;
    clearCode();
    knownMembers = null;
  };

  // ---- Rejoindre un groupe ----

  let nearbyTimer = null;
  let nearbyKey = null; // JSON [name, addr] of the selected nearby machine
  let nearbyShown = null; // signature of the list on screen

  function selectedTarget() {
    if ($("cible-adresse").checked) {
      return { kind: "address", text: $("adresse").value.trim() };
    }
    const radio = document.querySelector('input[name="cible"][data-index]:checked');
    if (radio) return { kind: "nearby", index: Number(radio.dataset.index), id: radio.dataset.machine };
    return null;
  }

  function renderNearby(list) {
    // Unchanged list: leave the radios alone (selection and keyboard focus stay).
    const signature = JSON.stringify(list.map((p) => [p.index, p.id, p.name, p.addr]));
    if (signature === nearbyShown) return;
    nearbyShown = signature;
    const focused = document.activeElement;
    const focusedKey = focused && $("proches-liste").contains(focused) ? focused.dataset.key : null;
    const rows = list.map((p, i) => {
      const id = "proche-" + i;
      const key = JSON.stringify([p.name, p.addr]);
      const radio = el("input", { type: "radio", name: "cible", id, value: "proche" });
      radio.dataset.index = String(p.index);
      radio.dataset.machine = p.id;
      radio.dataset.key = key;
      radio.checked = key === nearbyKey;
      radio.addEventListener("change", () => { nearbyKey = key; });
      const label = el("label", { className: "en-ligne", text: p.name + " (" + p.addr + ")" });
      label.htmlFor = id;
      return el("div", { className: "tuile" }, [radio, icon("modele-machine"), label]);
    });
    $("proches-liste").replaceChildren(...rows);
    if (focusedKey !== null) {
      const again = rows.map((r) => r.firstChild).find((r) => r.dataset.key === focusedKey);
      if (again) again.focus();
      else $("cible-adresse").focus();
    }
    // Its text is no longer « searching » from the first list on.
    delete $("proches-vide").dataset.i18n;
    $("proches-vide").textContent = list.length === 0 ? t("ui-nearby-none") : "";
    $("proches-vide").hidden = list.length > 0;
  }

  async function refreshNearby() {
    try {
      const list = await api.nearby();
      if (current === "rejoindre") renderNearby(list);
    } catch (e) {
      banner("rejoindre-banniere", errorText(e), "erreur");
    }
  }

  async function join(event) {
    event.preventDefault();
    banner("rejoindre-banniere", "");
    const target = selectedTarget();
    if (target === null) {
      banner("rejoindre-banniere", t("ui-join-no-target"), "erreur");
      return;
    }
    if (target.kind === "address" && target.text === "") {
      banner("rejoindre-banniere", t("ui-join-no-address"), "erreur");
      $("adresse").focus();
      return;
    }
    const code = $("code").value.replace(/\s+/g, "");
    if (!/^[0-9]{6}$/.test(code)) {
      banner("rejoindre-banniere", t("ui-join-bad-code"), "erreur");
      $("code").focus();
      return;
    }
    const button = $("rejoindre-bouton");
    button.disabled = true;
    banner("rejoindre-banniere", t("ui-joining"), "info");
    try {
      await api.join(target, code);
      refreshStates();
      $("code").value = "";
      banner("rejoindre-banniere", t("ui-joined"), "ok");
    } catch (e) {
      // A refused or unknown code cannot be retried: clear it for a new one.
      if (e && e.newCode) $("code").value = "";
      banner("rejoindre-banniere", errorText(e), "erreur");
    } finally {
      button.disabled = false;
    }
  }

  onShow.rejoindre = (again) => {
    // An earlier result must not pass for the state of now.
    if (!again) banner("rejoindre-banniere", "");
    refreshGroup();
    if (nearbyTimer === null) {
      refreshNearby();
      nearbyTimer = setInterval(refreshNearby, NEARBY_EVERY_MS);
    }
  };
  onHide.rejoindre = () => {
    if (nearbyTimer !== null) clearInterval(nearbyTimer);
    nearbyTimer = null;
    nearbyShown = null;
  };

  // ---- About ----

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

  /** The form showed settings no longer in use: reload it (never saved back). */
  async function onReglages() {
    // Until reloaded, a save is refused (the form holds the old values).
    settingsLoaded = false;
    // The repaired file may name another language: its texts first.
    await onLangue();
    // The repaired file may name another zoom too.
    await applyZoom();
    await loadSettings();
    if (settingsLoaded) banner("reglages-banniere", t("ui-settings-reloaded"), "info");
  }

  /** The old-group banner, shown while the node says so (not announced again). */
  const oldGroupShown = live(api.oldGroupClosed, (closed) => {
    const box = $("ancien-groupe");
    // Shown while a 0.1.x group is set aside and no new group exists.
    box.textContent = closed ? t("ui-old-group-banner") : "";
    box.hidden = !closed;
  });

  async function refreshOldGroup() {
    try {
      await oldGroupShown.refresh();
    } catch (e) {
      // Leave the banner as it is: the next state change asks again.
    }
  }

  function onEtat() {
    refreshStates();
    if (current === "machines") loadMembers();
    else if (current === "ajouter") checkNewMembers();
  }

  function onAncienneVersion(event) {
    if (current === "ajouter") banner("ajouter-banniere", String(event.payload), "erreur");
  }

  let shownLanguage = null;
  const BANNERS = SECTIONS.map((s) => s + "-banniere");

  /**
   * Reads the texts again; when the language changed, redraws what was written
   * with the old ones.
   */
  async function reloadTexts() {
    await loadTexts();
    // Compared once the texts are here: of two reads under way at once, only one
    // redraws, and neither clears what was written after it.
    const before = shownLanguage;
    shownLanguage = document.documentElement.lang;
    if (before === null || before === shownLanguage) return;
    // A result written in the old language is not kept.
    for (const id of BANNERS) banner(id, "");
    membersShown.forget();
    groupShown.forget();
    oldGroupShown.forget();
    networkShown.forget();
    nearbyShown = null;
    refreshStates();
    refreshNetwork();
    if (current === "machines") loadMembers();
    else if (current === "rejoindre") refreshNearby();
    else if (current === "a-propos") onShow["a-propos"]();
  }

  /** The language changed outside a save: a repaired config.toml was read. */
  async function onLangue() {
    try {
      await reloadTexts();
    } catch (e) {
      banner("reglages-banniere", errorText(e), "erreur");
    }
  }

  function start() {
    if (!T || !T.core || !T.event) {
      $("sans-tauri").hidden = false;
      return;
    }
    // Without texts the page is blank: say why.
    textsRead = reloadTexts().catch((e) => banner("reglages-banniere", errorText(e), "erreur"));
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
    T.event.listen(EVENT_REGLAGES, onReglages).catch((e) => banner("reglages-banniere", errorText(e), "erreur"));
    T.event.listen(EVENT_ANCIENNE_VERSION, onAncienneVersion).catch((e) => banner("ajouter-banniere", errorText(e), "erreur"));
    T.event.listen(EVENT_LANGUE, onLangue).catch((e) => banner("reglages-banniere", errorText(e), "erreur"));
    textsRead.then(() => {
      applyZoom();
      refreshStates();
      setInterval(pollGroup, GROUP_EVERY_MS);
      fromHash();
    });
  }

  start();
})();
