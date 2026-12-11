(() => {
  "use strict";

  const TOKEN_VERSION = 1;
  const APP_PEPPER = "amigo-invisible-2026-secret-salt";

  // Estado principal
  const state = {
    participants: Array.from({ length: 5 }, (_, i) => ({
      name: "",
      email: "",
      phone: "",
      placeholder: `Persona ${i + 1}`,
    })),
    exclusions: [], // [{ from: number, to: number }]
    smtpSupported: false,
    localDraw: null, // { participants, assignment, revealed: Set<number> }
  };

  // --- Utilidades criptográficas y aleatorias ---
  function cryptoRandomInt(maxExclusive) {
    const array = new Uint32Array(1);
    const limit = Math.floor(0xffffffff / maxExclusive) * maxExclusive;
    let rand;
    do {
      crypto.getRandomValues(array);
      rand = array[0];
    } while (rand >= limit);
    return rand % maxExclusive;
  }

  function shuffleArray(arr) {
    const copy = arr.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      const j = cryptoRandomInt(i + 1);
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  }

  function bytesToBase64Url(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function base64UrlToBytes(str) {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function keystreamByte(salt, index) {
    // Generador determinista sencillo basado en FNV-1a para ofuscar la URL
    let h = 2166136261;
    const seed = APP_PEPPER + ":" + index;
    for (let i = 0; i < salt.length; i++) {
      h ^= salt[i];
      h = Math.imul(h, 16777619);
    }
    for (let i = 0; i < seed.length; i++) {
      h ^= seed.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 24) & 0xff;
  }

  function encodeSecretToken(payload) {
    const json = JSON.stringify({ v: TOKEN_VERSION, ...payload });
    const plainBytes = new TextEncoder().encode(json);
    const salt = new Uint8Array(8);
    crypto.getRandomValues(salt);

    const cipher = new Uint8Array(salt.length + plainBytes.length);
    cipher.set(salt, 0);
    for (let i = 0; i < plainBytes.length; i++) {
      cipher[salt.length + i] = plainBytes[i] ^ keystreamByte(salt, i);
    }
    return bytesToBase64Url(cipher);
  }

  function decodeSecretToken(token) {
    try {
      const bytes = base64UrlToBytes(token);
      if (bytes.length < 10) return null;
      const salt = bytes.slice(0, 8);
      const cipher = bytes.slice(8);
      const plain = new Uint8Array(cipher.length);
      for (let i = 0; i < cipher.length; i++) {
        plain[i] = cipher[i] ^ keystreamByte(salt, i);
      }
      const data = JSON.parse(new TextDecoder().decode(plain));
      if (!data || data.v !== TOKEN_VERSION || !data.g || !data.r) return null;
      return data;
    } catch {
      return null;
    }
  }

  // --- Algoritmo de sorteo (derangement con exclusiones) ---
  function findDerangement(n, exclusions) {
    if (n < 2) return null;

    const exclMap = Array.from({ length: n }, () => new Set());
    for (let i = 0; i < n; i++) exclMap[i].add(i);
    for (const pair of exclusions) {
      if (pair.from >= 0 && pair.from < n && pair.to >= 0 && pair.to < n) {
        exclMap[pair.from].add(pair.to);
      }
    }

    const candidates = Array.from({ length: n }, (_, i) => {
      const allowed = [];
      for (let j = 0; j < n; j++) {
        if (!exclMap[i].has(j)) allowed.push(j);
      }
      return shuffleArray(allowed);
    });

    if (candidates.some((list) => list.length === 0)) return null;

    const order = Array.from({ length: n }, (_, i) => i).sort(
      (a, b) => candidates[a].length - candidates[b].length
    );
    const assignment = new Array(n).fill(-1);
    const used = new Array(n).fill(false);

    function backtrack(pos) {
      if (pos === n) return true;
      const giver = order[pos];
      for (const receiver of candidates[giver]) {
        if (!used[receiver]) {
          used[receiver] = true;
          assignment[giver] = receiver;
          if (backtrack(pos + 1)) return true;
          used[receiver] = false;
          assignment[giver] = -1;
        }
      }
      return false;
    }

    return backtrack(0) ? assignment : null;
  }

  // --- Toast y utilidades UI ---
  let toastTimer = null;
  function showToast(message) {
    const el = document.getElementById("global-toast");
    el.textContent = message;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function getEventInfo() {
    return {
      title: document.getElementById("event-title").value.trim() || "Amigo Invisible",
      budget: document.getElementById("event-budget").value.trim(),
      date: document.getElementById("event-date").value.trim(),
      notes: document.getElementById("event-notes").value.trim(),
    };
  }

  function validateParticipants({ requireEmail }) {
    const list = [];
    const seenNames = new Set();
    const seenEmails = new Set();

    for (let i = 0; i < state.participants.length; i++) {
      const p = state.participants[i];
      const name = p.name.trim();
      const email = p.email.trim();

      if (!name) {
        return { error: `Falta el nombre del participante #${i + 1}.` };
      }
      const nameKey = name.toLowerCase();
      if (seenNames.has(nameKey)) {
        return { error: `El nombre "${name}" está repetido. Añade un apellido o apodo para distinguirlos.` };
      }
      seenNames.add(nameKey);

      if (requireEmail) {
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          return { error: `El correo de "${name}" no parece válido.` };
        }
        const emailKey = email.toLowerCase();
        if (seenEmails.has(emailKey)) {
          return { error: `El correo "${email}" está repetido.` };
        }
        seenEmails.add(emailKey);
      }

      list.push({ name, email, phone: (p.phone || "").trim() });
    }

    if (list.length < 2) {
      return { error: "Necesitas al menos 2 participantes para hacer el sorteo." };
    }
    return { participants: list };
  }

  // --- Renderizado de participantes y exclusiones ---
  function renderParticipants() {
    const container = document.getElementById("participants-list");
    container.innerHTML = "";

    state.participants.forEach((p, index) => {
      const row = document.createElement("div");
      row.className = "participant-row";

      const badge = document.createElement("span");
      badge.className = "participant-index";
      badge.textContent = String(index + 1);

      const nameInput = document.createElement("input");
      nameInput.type = "text";
      nameInput.placeholder = `Nombre (${p.placeholder || `Persona ${index + 1}`})`;
      nameInput.value = p.name;
      nameInput.setAttribute("aria-label", `Nombre del participante ${index + 1}`);
      nameInput.addEventListener("input", (e) => {
        state.participants[index].name = e.target.value;
        renderExclusionSelects();
        renderExclusionsList();
      });

      const emailInput = document.createElement("input");
      emailInput.type = "email";
      emailInput.placeholder = "correo@ejemplo.com (opcional)";
      emailInput.value = p.email;
      emailInput.setAttribute("aria-label", `Correo del participante ${index + 1}`);
      emailInput.addEventListener("input", (e) => {
        state.participants[index].email = e.target.value;
      });

      const phoneInput = document.createElement("input");
      phoneInput.type = "tel";
      phoneInput.placeholder = "WhatsApp (ej. 612345678)";
      phoneInput.value = p.phone || "";
      phoneInput.setAttribute("aria-label", `Teléfono WhatsApp del participante ${index + 1}`);
      phoneInput.addEventListener("input", (e) => {
        state.participants[index].phone = e.target.value;
      });

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn-icon";
      removeBtn.title = "Quitar participante";
      removeBtn.textContent = "✕";
      removeBtn.disabled = state.participants.length <= 2;
      removeBtn.addEventListener("click", () => {
        if (state.participants.length <= 2) return;
        state.participants.splice(index, 1);
        state.exclusions = state.exclusions
          .filter((ex) => ex.from !== index && ex.to !== index)
          .map((ex) => ({
            from: ex.from > index ? ex.from - 1 : ex.from,
            to: ex.to > index ? ex.to - 1 : ex.to,
          }));
        renderParticipants();
      });

      row.append(badge, nameInput, emailInput, phoneInput, removeBtn);
      container.appendChild(row);
    });

    renderExclusionSelects();
    renderExclusionsList();
  }

  function renderExclusionSelects() {
    const fromSel = document.getElementById("excl-from");
    const toSel = document.getElementById("excl-to");
    const prevFrom = fromSel.value;
    const prevTo = toSel.value;

    fromSel.innerHTML = "";
    toSel.innerHTML = "";

    state.participants.forEach((p, i) => {
      const label = p.name.trim() || `Participante #${i + 1}`;
      const opt1 = new Option(label, String(i));
      const opt2 = new Option(label, String(i));
      fromSel.add(opt1);
      toSel.add(opt2);
    });

    if (prevFrom && Number(prevFrom) < state.participants.length) fromSel.value = prevFrom;
    if (prevTo && Number(prevTo) < state.participants.length) {
      toSel.value = prevTo;
    } else if (state.participants.length > 1) {
      toSel.value = "1";
    }
  }

  function renderExclusionsList() {
    const list = document.getElementById("exclusions-list");
    list.innerHTML = "";
    state.exclusions.forEach((ex, idx) => {
      const fromName = state.participants[ex.from]?.name.trim() || `#${ex.from + 1}`;
      const toName = state.participants[ex.to]?.name.trim() || `#${ex.to + 1}`;

      const li = document.createElement("li");
      li.className = "chip";
      const span = document.createElement("span");
      span.textContent = `${fromName} ✕→ ${toName}`;

      const del = document.createElement("button");
      del.type = "button";
      del.textContent = "×";
      del.title = "Eliminar regla";
      del.addEventListener("click", () => {
        state.exclusions.splice(idx, 1);
        renderExclusionsList();
      });

      li.append(span, del);
      list.appendChild(li);
    });
  }

  // --- Modo 1: Enlaces secretos ---
  function generateSecretLinks() {
    const check = validateParticipants({ requireEmail: false });
    const resultsEl = document.getElementById("links-results");
    resultsEl.classList.remove("hidden");
    resultsEl.innerHTML = "";

    if (check.error) {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = check.error;
      resultsEl.appendChild(err);
      return;
    }

    const customBase = document.getElementById("links-base-url").value.trim();
    let parsedBase;
    try {
      parsedBase = new URL(customBase || window.location.href);
    } catch {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = "Escribe una URL pública válida, por ejemplo https://tu-sorteo.netlify.app/.";
      resultsEl.appendChild(err);
      return;
    }

    parsedBase.search = "";
    parsedBase.hash = "";
    if (!["http:", "https:"].includes(parsedBase.protocol) || isLocalOnlyUrl(parsedBase)) {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent =
        "Para compartir enlaces, primero publica la web y pega aquí su URL pública (por ejemplo, https://tu-sorteo.netlify.app/). Una dirección file://, localhost o de red local solo funciona en tu dispositivo o red.";
      resultsEl.appendChild(err);
      return;
    }

    const participants = check.participants;
    const assignment = findDerangement(participants.length, state.exclusions);
    if (!assignment) {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = "No hay ninguna combinación válida con esas exclusiones. Elimina alguna regla e inténtalo de nuevo.";
      resultsEl.appendChild(err);
      return;
    }

    const eventInfo = getEventInfo();
    const baseUrl = parsedBase.toString();
    const defaultPrefix = document.getElementById("wa-country-code").value.replace(/\D/g, "");

    function normalizeWhatsAppPhone(rawPhone) {
      const trimmed = (rawPhone || "").trim();
      if (!trimmed) return "";
      const hasPlusOrIntl = trimmed.startsWith("+") || trimmed.startsWith("00");
      let digits = trimmed.replace(/\D/g, "");
      if (trimmed.startsWith("00")) {
        digits = digits.slice(2);
      }
      if (!digits) return "";
      if (!hasPlusOrIntl && digits.length <= 10 && defaultPrefix && !digits.startsWith(defaultPrefix)) {
        digits = defaultPrefix + digits;
      }
      return digits;
    }

    resultsEl.innerHTML = "";
    const banner = document.createElement("div");
    banner.className = "alert alert-success";
    banner.innerHTML =
      "<strong>✅ ¡Sorteo realizado sin spoilers!</strong> Envía a cada persona su enlace secreto por WhatsApp o email. Al abrirlo, cada uno verá a quién le ha tocado regalar.";
    resultsEl.appendChild(banner);

    participants.forEach((giver, i) => {
      const receiver = participants[assignment[i]];
      const token = encodeSecretToken({
        t: eventInfo.title,
        b: eventInfo.budget,
        d: eventInfo.date,
        n: eventInfo.notes,
        g: giver.name,
        r: receiver.name,
      });
      const personalUrl = `${baseUrl}?p=${token}`;
      const waDigits = normalizeWhatsAppPhone(giver.phone);

      const item = document.createElement("div");
      item.className = "result-item";

      const info = document.createElement("div");
      info.className = "result-person";
      const strong = document.createElement("strong");
      strong.textContent = giver.name;
      const sub = document.createElement("span");
      const contactParts = [giver.phone, giver.email].filter(Boolean);
      sub.textContent = contactParts.join(" · ") || "Sin teléfono ni correo (puedes copiar el enlace)";
      info.append(strong, sub);

      const actions = document.createElement("div");
      actions.className = "result-actions";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-secondary btn-sm";
      copyBtn.textContent = "📋 Copiar enlace";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(personalUrl);
          showToast(`Enlace secreto de ${giver.name} copiado`);
        } catch {
          prompt(`Copia el enlace secreto de ${giver.name}:`, personalUrl);
        }
      });

      const waBtn = document.createElement("a");
      waBtn.className = "btn btn-whatsapp btn-sm";
      const waText = `¡Hola ${giver.name}! Ya está listo el sorteo de ${eventInfo.title}. Entra aquí para descubrir a quién te toca regalar (es secreto): ${personalUrl}`;
      waBtn.href = waDigits
        ? `https://wa.me/${waDigits}?text=${encodeURIComponent(waText)}`
        : `https://wa.me/?text=${encodeURIComponent(waText)}`;
      waBtn.target = "_blank";
      waBtn.rel = "noopener";
      waBtn.textContent = waDigits ? "💬 Abrir chat WhatsApp" : "💬 WhatsApp (elegir contacto)";

      actions.append(copyBtn, waBtn);

      if (giver.email) {
        const mailBtn = document.createElement("a");
        mailBtn.className = "btn btn-accent btn-sm";
        const subject = `🎁 ${eventInfo.title}: tu enlace secreto`;
        const body =
          `¡Hola, ${giver.name}!\n\n` +
          `Hemos hecho el sorteo de ${eventInfo.title}.\n` +
          `Haz clic en tu enlace personal para descubrir a quién te ha tocado regalar:\n\n` +
          `${personalUrl}\n\n` +
          `¡Recuerda mantenerlo en secreto! 🤫`;
        mailBtn.href = `mailto:${encodeURIComponent(giver.email)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
        mailBtn.textContent = "✉️ Enviar Email";
        actions.appendChild(mailBtn);
      }

      item.append(info, actions);
      resultsEl.appendChild(item);
    });
  }

  function isLocalOnlyUrl(url) {
    const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") ||
      hostname === "::1" ||
      hostname.startsWith("fc") ||
      hostname.startsWith("fd") ||
      hostname.startsWith("fe80:")
    ) {
      return true;
    }

    const octets = hostname.split(".").map(Number);
    if (
      octets.length === 4 &&
      octets.every((octet) => Number.isInteger(octet) && octet >= 0 && octet <= 255)
    ) {
      return (
        octets[0] === 10 ||
        octets[0] === 127 ||
        (octets[0] === 169 && octets[1] === 254) ||
        (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
        (octets[0] === 192 && octets[1] === 168)
      );
    }
    return false;
  }

  // --- Modo 2: Envío automático SMTP ---
  async function checkBackendHealth() {
    const isLocalHost =
      window.location.protocol === "file:" || isLocalOnlyUrl(new URL(window.location.href));
    const isGitHubPages = window.location.hostname.endsWith(".github.io");
    if (isLocalHost) {
      document.getElementById("file-protocol-warning").classList.remove("hidden");
    }

    if (window.location.protocol === "file:" || isGitHubPages) {
      state.smtpSupported = false;
      document.getElementById("smtp-unavailable-banner").classList.remove("hidden");
      return;
    }
    try {
      const res = await fetch("/api/health", { cache: "no-store" });
      if (res.ok) {
        const data = await res.json();
        state.smtpSupported = Boolean(data.smtpSupported);
      }
    } catch {
      state.smtpSupported = false;
    }
    if (!state.smtpSupported) {
      document.getElementById("smtp-unavailable-banner").classList.remove("hidden");
    }
  }

  async function sendAutomaticEmails({ dryRun }) {
    const statusEl = document.getElementById("email-status");
    statusEl.classList.remove("hidden");
    statusEl.innerHTML = "";

    const check = validateParticipants({ requireEmail: true });
    if (check.error) {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = check.error;
      statusEl.appendChild(err);
      return;
    }

    if (!state.smtpSupported) {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent =
        "El servidor Python (server.py) no está activo. Ejecuta 'python3 server.py' y abre http://127.0.0.1:8080 para enviar correos automáticos.";
      statusEl.appendChild(err);
      return;
    }

    const smtp = {
      host: document.getElementById("smtp-host").value.trim(),
      port: Number(document.getElementById("smtp-port").value || 587),
      security: document.getElementById("smtp-security").value,
      username: document.getElementById("smtp-user").value.trim(),
      password: document.getElementById("smtp-pass").value,
      fromName: document.getElementById("smtp-from-name").value.trim(),
      fromEmail: document.getElementById("smtp-user").value.trim(),
    };

    if (!dryRun && (!smtp.host || !smtp.username || !smtp.password)) {
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = "Completa el servidor SMTP, tu correo y la contraseña de aplicación antes de enviar.";
      statusEl.appendChild(err);
      return;
    }

    const btnSend = document.getElementById("btn-send-emails");
    const btnDry = document.getElementById("btn-dry-run");
    btnSend.disabled = true;
    btnDry.disabled = true;
    btnSend.textContent = dryRun ? "Comprobando..." : "Enviando correos...";

    try {
      const res = await fetch("/api/draw-and-send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          participants: check.participants,
          exclusions: state.exclusions,
          event: getEventInfo(),
          smtp,
          dryRun,
        }),
      });
      const data = await res.json();

      const box = document.createElement("div");
      if (!res.ok || !data.ok) {
        box.className = "alert alert-error";
        box.textContent = data.error || "Error al procesar el sorteo.";
      } else if (data.dryRun) {
        box.className = "alert alert-success";
        box.textContent = `🧪 Simulacro correcto: se habría realizado el sorteo para ${data.sentCount} personas (${data.recipients.join(", ")}) sin errores ni repeticiones.`;
      } else {
        box.className = "alert alert-success";
        box.textContent = `✅ ¡Listo! Se han enviado ${data.sentCount} correos secretos a: ${data.recipients.join(", ")}. Nadie sabe quién ha tocado a quién.`;
      }
      statusEl.appendChild(box);
    } catch {
      const box = document.createElement("div");
      box.className = "alert alert-error";
      box.textContent = "No se pudo conectar con el servidor local.";
      statusEl.appendChild(box);
    } finally {
      btnSend.disabled = false;
      btnDry.disabled = false;
      btnSend.textContent = "✉️ Sortear y enviar correos ahora";
    }
  }

  // --- Modo 3: Presencial en el mismo dispositivo ---
  function startLocalDraw() {
    const check = validateParticipants({ requireEmail: false });
    const stage = document.getElementById("local-stage");
    stage.classList.remove("hidden");

    if (check.error) {
      stage.innerHTML = "";
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = check.error;
      stage.appendChild(err);
      return;
    }

    const assignment = findDerangement(check.participants.length, state.exclusions);
    if (!assignment) {
      stage.innerHTML = "";
      const err = document.createElement("div");
      err.className = "alert alert-error";
      err.textContent = "No existe combinación válida con las exclusiones actuales.";
      stage.appendChild(err);
      return;
    }

    state.localDraw = {
      participants: check.participants,
      assignment,
      revealed: new Set(),
    };
    renderLocalGrid();
  }

  function renderLocalGrid(activeIndex = null, step = "confirm") {
    const stage = document.getElementById("local-stage");
    const draw = state.localDraw;
    stage.innerHTML = "";

    const info = document.createElement("p");
    info.className = "muted";
    info.textContent = "Pulsa tu nombre cuando tengas el dispositivo en tus manos:";
    stage.appendChild(info);

    const grid = document.createElement("div");
    grid.className = "local-grid";

    draw.participants.forEach((p, idx) => {
      const done = draw.revealed.has(idx);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `local-person-btn${done ? " done" : ""}`;
      btn.disabled = done;

      const nameSpan = document.createElement("span");
      nameSpan.textContent = p.name;
      const statusSpan = document.createElement("small");
      statusSpan.textContent = done ? "✓ Ya visto" : "🎁 Ver resultado";

      btn.append(nameSpan, statusSpan);
      btn.addEventListener("click", () => renderLocalGrid(idx, "confirm"));
      grid.appendChild(btn);
    });

    stage.appendChild(grid);

    if (activeIndex !== null) {
      const giver = draw.participants[activeIndex];
      const receiver = draw.participants[draw.assignment[activeIndex]];

      const modal = document.createElement("div");
      modal.className = "local-modal-box";

      if (step === "confirm") {
        const p = document.createElement("p");
        p.innerHTML = "¿Eres <strong></strong>? Asegúrate de que nadie más esté mirando.";
        p.querySelector("strong").textContent = giver.name;

        const actions = document.createElement("div");
        actions.className = "action-bar";
        actions.style.justifyContent = "center";

        const cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "btn btn-secondary";
        cancelBtn.textContent = "Cancelar";
        cancelBtn.addEventListener("click", () => renderLocalGrid(null));

        const showBtn = document.createElement("button");
        showBtn.type = "button";
        showBtn.className = "btn btn-primary";
        showBtn.textContent = `Sí, soy ${giver.name} — Mostrar`;
        showBtn.addEventListener("click", () => renderLocalGrid(activeIndex, "revealed"));

        actions.append(cancelBtn, showBtn);
        modal.append(p, actions);
      } else {
        const label = document.createElement("p");
        label.className = "label-small";
        label.textContent = `${giver.name}, te ha tocado hacerle un regalo a:`;

        const box = document.createElement("div");
        box.className = "target-box";
        const target = document.createElement("span");
        target.className = "target-name";
        target.textContent = receiver.name;
        box.appendChild(target);

        const hideBtn = document.createElement("button");
        hideBtn.type = "button";
        hideBtn.className = "btn btn-accent";
        hideBtn.textContent = "🙈 Ya lo he visto, ocultar y pasar";
        hideBtn.addEventListener("click", () => {
          draw.revealed.add(activeIndex);
          renderLocalGrid(null);
        });

        modal.append(label, box, hideBtn);
      }

      stage.appendChild(modal);
    }
  }

  // --- Vista Participante (?p=...) ---
  function initRevealView(token) {
    const data = decodeSecretToken(token);
    const organizer = document.getElementById("organizer-view");
    const reveal = document.getElementById("reveal-view");
    const subtitle = document.getElementById("hero-subtitle");

    if (!data) {
      showToast("El enlace del sorteo no es válido o está incompleto.");
      return false;
    }

    organizer.classList.add("hidden");
    reveal.classList.remove("hidden");
    subtitle.textContent = "Has recibido una invitación secreta para descubrir a tu Amigo Invisible.";

    document.getElementById("reveal-event-title").textContent = data.t || "Amigo Invisible";
    document.getElementById("reveal-giver-name").textContent = data.g;
    document.getElementById("reveal-target-name").textContent = data.r;

    const detailsList = document.getElementById("reveal-details");
    detailsList.innerHTML = "";
    const items = [];
    if (data.b) items.push(`💰 Presupuesto: ${data.b}`);
    if (data.d) items.push(`📅 Fecha: ${data.d}`);
    if (data.n) items.push(`📝 Notas: ${data.n}`);
    if (items.length > 0) {
      items.forEach((text) => {
        const li = document.createElement("li");
        li.textContent = text;
        detailsList.appendChild(li);
      });
      detailsList.classList.remove("hidden");
    }

    document.getElementById("btn-open-gift").addEventListener("click", () => {
      document.getElementById("reveal-locked").classList.add("hidden");
      document.getElementById("reveal-unlocked").classList.remove("hidden");
      document.getElementById("gift-icon").textContent = "🎉";
      launchConfetti();
    });

    return true;
  }

  function launchConfetti() {
    const canvas = document.getElementById("confetti-canvas");
    const ctx = canvas.getContext("2d");
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;

    const colors = ["#dc2626", "#0f766e", "#f59e0b", "#2563eb", "#ec4899"];
    const pieces = Array.from({ length: 90 }, () => ({
      x: Math.random() * canvas.width,
      y: -20 - Math.random() * 140,
      w: 6 + Math.random() * 6,
      h: 8 + Math.random() * 8,
      vx: (Math.random() - 0.5) * 4,
      vy: 3 + Math.random() * 4,
      rot: Math.random() * Math.PI * 2,
      vrot: (Math.random() - 0.5) * 0.2,
      color: colors[Math.floor(Math.random() * colors.length)],
    }));

    let frame = 0;
    function tick() {
      frame++;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      pieces.forEach((p) => {
        p.x += p.vx;
        p.y += p.vy;
        p.rot += p.vrot;
        ctx.save();
        ctx.translate(p.x, p.y);
        ctx.rotate(p.rot);
        ctx.fillStyle = p.color;
        ctx.fillRect(-p.w / 2, -p.h / 2, p.w, p.h);
        ctx.restore();
      });
      if (frame < 160) {
        requestAnimationFrame(tick);
      } else {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
      }
    }
    requestAnimationFrame(tick);
  }

  // --- Inicialización y eventos ---
  function init() {
    const params = new URLSearchParams(window.location.search);
    const token = params.get("p");
    if (token && initRevealView(token)) {
      return;
    }

    renderParticipants();
    checkBackendHealth();

    document.getElementById("btn-add-participant").addEventListener("click", () => {
      state.participants.push({
        name: "",
        email: "",
        phone: "",
        placeholder: `Persona ${state.participants.length + 1}`,
      });
      renderParticipants();
    });

    document.getElementById("btn-fill-demo").addEventListener("click", () => {
      state.participants = [
        { name: "Lucía", email: "lucia@ejemplo.com", phone: "600111222" },
        { name: "Carlos", email: "carlos@ejemplo.com", phone: "600222333" },
        { name: "Marta", email: "marta@ejemplo.com", phone: "600333444" },
        { name: "Javier", email: "javier@ejemplo.com", phone: "600444555" },
        { name: "Sofía", email: "sofia@ejemplo.com", phone: "600555666" },
      ];
      state.exclusions = [];
      renderParticipants();
      showToast("5 participantes de ejemplo cargados");
    });

    document.getElementById("btn-add-exclusion").addEventListener("click", () => {
      const from = Number(document.getElementById("excl-from").value);
      const to = Number(document.getElementById("excl-to").value);
      const mutual = document.getElementById("excl-mutual").checked;

      if (from === to) {
        showToast("Una persona ya no puede regalarse a sí misma por defecto.");
        return;
      }
      const addPair = (a, b) => {
        if (!state.exclusions.some((ex) => ex.from === a && ex.to === b)) {
          state.exclusions.push({ from: a, to: b });
        }
      };
      addPair(from, to);
      if (mutual) addPair(to, from);
      renderExclusionsList();
    });

    // Tabs de modos
    document.querySelectorAll(".tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const mode = tab.dataset.mode;
        document.querySelectorAll(".tab").forEach((t) => {
          const active = t === tab;
          t.classList.toggle("active", active);
          t.setAttribute("aria-selected", String(active));
        });
        document.querySelectorAll(".tab-panel").forEach((panel) => {
          panel.classList.toggle("hidden", panel.id !== `panel-${mode}`);
        });
      });
    });

    // Preset SMTP
    document.getElementById("smtp-preset").addEventListener("change", (e) => {
      const host = document.getElementById("smtp-host");
      const port = document.getElementById("smtp-port");
      const sec = document.getElementById("smtp-security");
      if (e.target.value === "gmail") {
        host.value = "smtp.gmail.com";
        port.value = "587";
        sec.value = "starttls";
      } else if (e.target.value === "outlook") {
        host.value = "smtp-mail.outlook.com";
        port.value = "587";
        sec.value = "starttls";
      }
    });

    document.getElementById("btn-generate-links").addEventListener("click", generateSecretLinks);
    document.getElementById("btn-dry-run").addEventListener("click", () => sendAutomaticEmails({ dryRun: true }));
    document.getElementById("btn-send-emails").addEventListener("click", () => sendAutomaticEmails({ dryRun: false }));
    document.getElementById("btn-start-local").addEventListener("click", startLocalDraw);
  }

  document.addEventListener("DOMContentLoaded", init);
})();
