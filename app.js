document.addEventListener("DOMContentLoaded", () => {
  const sectionLogin = document.getElementById("section-login");
  const sectionUser  = document.getElementById("section-user");
  const statusBar    = document.getElementById("status-bar");

  // ── Exibe mensagem temporária na status bar ────────
  function showStatus(message, type = "info") {
    statusBar.textContent = message;
    statusBar.className   = `status-bar status-${type}`;
    statusBar.classList.remove("hidden");
    setTimeout(() => statusBar.classList.add("hidden"), 4000);
  }

  // ── Renderiza usuário autenticado ─────────────────
  function renderAuthenticated() {
    const tokens = TokenStorage.get();
    const claims = AuthService.decodeJwt(tokens.access_token);
    const expiry = new Date(parseInt(tokens.expiry, 10));

    sectionLogin.classList.add("hidden");
    sectionUser.classList.remove("hidden");

    document.getElementById("user-info").innerHTML = `
      <strong>Subject:</strong> ${claims?.sub       ?? "—"}<br/>
      <strong>Email:</strong>   ${claims?.email      ?? "—"}<br/>
      <strong>Nome:</strong>    ${claims?.name        ?? claims?.given_name ?? "—"}<br/>
      <strong>Escopos:</strong> ${claims?.scope       ?? "—"}<br/>
      <strong>Expira em:</strong> ${expiry.toLocaleString("pt-BR")}
    `;

    document.getElementById("access-token").textContent =
      tokens.access_token ?? "—";

    document.getElementById("token-claims").textContent =
      JSON.stringify(claims, null, 2);

    // Mostra se refresh_token está disponível
    document.getElementById("refresh-token-status").textContent =
      tokens.refresh_token
        ? "Refresh token disponível ✔"
        : "Sem refresh token — renovação manual indisponível";

    // Inicia renovação automática
    AuthService.scheduleRefreshIfAuthenticated();
  }

  function renderUnauthenticated() {
    sectionLogin.classList.remove("hidden");
    sectionUser.classList.add("hidden");
  }

  // ── Estado inicial ─────────────────────────────────
  if (AuthService.isAuthenticated()) {
    renderAuthenticated();
  } else {
    renderUnauthenticated();
  }

  // ── Evento de renovação automática ────────────────
  window.addEventListener("tokenRefreshed", () => {
    showStatus("Token renovado automaticamente.", "success");
    renderAuthenticated();
  });

  // ── Botões ─────────────────────────────────────────
  document.getElementById("btn-login").addEventListener("click", () => {
    AuthService.login();
  });

  document.getElementById("btn-userinfo").addEventListener("click", async () => {
    try {
      const info = await AuthService.getUserInfo();
      document.getElementById("token-claims").textContent =
        JSON.stringify(info, null, 2);
      showStatus("UserInfo carregado com sucesso!", "success");
    } catch (err) {
      showStatus("Erro ao buscar UserInfo: " + err.message, "error");
    }
  });

  document.getElementById("btn-refresh").addEventListener("click", async () => {
    try {
      await AuthService.refreshToken();
      renderAuthenticated();
      showStatus("Token renovado manualmente com sucesso!", "success");
    } catch (err) {
      showStatus("Erro ao renovar: " + err.message, "error");
    }
  });

  document.getElementById("btn-logout").addEventListener("click", () => {
    AuthService.logout();
  });
});