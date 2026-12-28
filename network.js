(() => {
  const home = document.getElementById("home");
  if (!home || home.style.display === "none") return;

  const configuredUrl = typeof window.INFINTUS_API_URL === "string"
    ? window.INFINTUS_API_URL.trim()
    : "";
  let apiBase = "";
  if (configuredUrl) {
    try {
      const parsed = new URL(configuredUrl);
      if (parsed.protocol === "https:" &&
          parsed.pathname === "/" && !parsed.search && !parsed.hash) {
        apiBase = parsed.origin;
      }
    } catch {
      apiBase = "";
    }
  }

  const tokenKey = "infintus_network_session";
  const loginButton = document.getElementById("github-login");
  const status = document.getElementById("network-status");
  const accountPanel = document.getElementById("network-account");
  const accountName = document.getElementById("network-account-name");
  const registerForm = document.getElementById("network-register-form");
  const registerSubmit = document.getElementById("network-register-submit");
  const leaveButton = document.getElementById("network-leave");
  const membersList = document.getElementById("network-members");
  const emptyMembers = document.getElementById("network-members-empty");
  let accountState = null;

  function setStatus(message, state = "") {
    status.textContent = message;
    status.dataset.state = state;
  }

  function messageForError(error) {
    const messages = {
      invalid_profile: "Verifică numele, descrierea și acordul pentru profilul public.",
      invalid_json: "Datele formularului nu au putut fi citite.",
      origin_not_allowed: "Această adresă de site nu este autorizată pentru rețea.",
      unauthorized: "Sesiunea a expirat. Conectează-te din nou.",
    };
    return messages[error.message] || "Serviciul de rețea nu a răspuns. Încearcă din nou.";
  }

  async function request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    const token = sessionStorage.getItem(tokenKey);
    if (token) headers.set("Authorization", `Bearer ${token}`);
    if (options.body) headers.set("Content-Type", "application/json");
    let response;
    try {
      response = await fetch(`${apiBase}${path}`, {
        ...options,
        headers,
        cache: "no-store",
        credentials: "omit",
      });
    } catch {
      throw new Error("network_unavailable");
    }
    const data = await response.json().catch(() => null);
    if (!response.ok) throw new Error(data?.error || "request_failed");
    return data;
  }

  function renderAccount(account, member) {
    accountState = { account, member };
    loginButton.hidden = true;
    accountPanel.hidden = false;
    accountName.textContent = `Conectat ca @${account.githubUsername}`;
    registerForm.hidden = false;
    document.getElementById("network-display-name").value =
      member?.display_name || account.githubUsername;
    document.getElementById("network-bio").value = member?.bio || "";
    document.getElementById("network-public-consent").checked = Boolean(member);
    registerSubmit.textContent = member ? "Salvează profilul public" : "Înscrie-mă în rețea";
    leaveButton.hidden = !member;
    if (member) {
      setStatus("Profilul tău este afișat public în director.", "success");
    } else {
      setStatus("Autentificarea a reușit. Completează profilul ca să te înscrii.");
    }
  }

  function renderSignedOut() {
    accountState = null;
    loginButton.hidden = false;
    accountPanel.hidden = true;
    registerForm.hidden = true;
    leaveButton.hidden = true;
  }

  function renderMember(member) {
    const item = document.createElement("li");
    item.className = "network-member";

    const avatar = document.createElement("img");
    avatar.className = "network-member-avatar";
    avatar.src = member.avatar_url;
    avatar.alt = "";
    avatar.loading = "lazy";
    avatar.referrerPolicy = "no-referrer";
    avatar.addEventListener("error", () => { avatar.hidden = true; }, { once: true });

    const details = document.createElement("div");
    const name = document.createElement("div");
    name.className = "network-member-name";
    name.textContent = member.display_name;

    const github = document.createElement("a");
    github.className = "network-member-github";
    github.href = `https://github.com/${encodeURIComponent(member.github_username)}`;
    github.target = "_blank";
    github.rel = "noopener noreferrer";
    github.textContent = `@${member.github_username}`;
    name.append(github);

    const bio = document.createElement("p");
    bio.className = "network-member-bio";
    bio.textContent = member.bio;
    details.append(name, bio);
    item.append(avatar, details);
    membersList.append(item);
  }

  async function loadMembers() {
    if (!apiBase) {
      emptyMembers.textContent = "Directorul public va apărea după configurarea backendului.";
      emptyMembers.hidden = false;
      return;
    }
    try {
      const data = await request("/api/members");
      membersList.replaceChildren();
      for (const member of data.members) renderMember(member);
      emptyMembers.textContent = data.members.length
        ? ""
        : "Momentan nu există membri înscriși.";
      emptyMembers.hidden = data.members.length > 0;
    } catch {
      emptyMembers.textContent = "Directorul public nu a putut fi încărcat.";
      emptyMembers.hidden = false;
    }
  }

  async function loadAccount() {
    const tokenFromRedirect = new URLSearchParams(location.hash.slice(1)).get("infintus_token");
    const authFailed = new URLSearchParams(location.hash.slice(1)).get("infintus_auth") === "failed";
    if (tokenFromRedirect) sessionStorage.setItem(tokenKey, tokenFromRedirect);
    if (tokenFromRedirect || authFailed) {
      history.replaceState(null, "", `${location.pathname}${location.search}`);
      document.getElementById("network").scrollIntoView();
    }

    if (!apiBase) {
      loginButton.disabled = true;
      setStatus("Autentificarea va fi disponibilă după configurarea backendului.");
      return;
    }

    loginButton.disabled = false;
    if (authFailed) {
      setStatus("Autentificarea GitHub nu a reușit. Încearcă din nou.", "error");
    } else if (sessionStorage.getItem(tokenKey)) {
      try {
        const data = await request("/api/me");
        renderAccount(data.account, data.member);
      } catch (error) {
        sessionStorage.removeItem(tokenKey);
        renderSignedOut();
        setStatus(messageForError(error), "error");
      }
    } else {
      setStatus("Conectează-te cu GitHub pentru a-ți crea profilul în rețea.");
    }
  }

  loginButton.addEventListener("click", () => {
    if (apiBase) window.location.assign(`${apiBase}/auth/github`);
  });

  registerForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (!registerForm.reportValidity()) return;
    registerSubmit.disabled = true;
    try {
      const formData = new FormData(registerForm);
      const data = await request("/api/register", {
        method: "POST",
        body: JSON.stringify({
          displayName: formData.get("displayName"),
          bio: formData.get("bio"),
          publicConsent: formData.get("publicConsent") === "on",
        }),
      });
      renderAccount(accountState.account, data.member);
      await loadMembers();
    } catch (error) {
      setStatus(messageForError(error), "error");
    } finally {
      registerSubmit.disabled = false;
    }
  });

  document.getElementById("network-logout").addEventListener("click", async () => {
    try {
      await request("/api/logout", { method: "POST" });
      sessionStorage.removeItem(tokenKey);
      renderSignedOut();
      setStatus("Te-ai deconectat.");
    } catch (error) {
      setStatus(messageForError(error), "error");
    }
  });

  leaveButton.addEventListener("click", async () => {
    if (!window.confirm("Ștergi profilul public și părăsești rețeaua?")) return;
    leaveButton.disabled = true;
    try {
      await request("/api/membership", { method: "DELETE" });
      renderAccount(accountState.account, null);
      await loadMembers();
      setStatus("Profilul public a fost șters. Te poți înscrie din nou oricând.");
    } catch (error) {
      setStatus(messageForError(error), "error");
    } finally {
      leaveButton.disabled = false;
    }
  });

  if (!apiBase) loginButton.disabled = true;
  loadMembers();
  loadAccount();
})();
