// =====================================================
// Configurações do Authorization Server
// =====================================================
const AUTH_CONFIG = {
  authority:                  "http://localhost:8010",
  client_id:                  "meu-client-js",
  client_secret:              "meu-secret-123",           // necessário sem PKCE
  redirect_uri:               "http://localhost:3000/callback.html",
  post_logout_redirect_uri:   "http://localhost:3000",
  response_type:              "code",
  scope:                      "openid profile email",

  // Endpoints padrão do Spring Authorization Server
  endpoints: {
    authorization: "/oauth2/authorize",
    token:         "/oauth2/token",
    userinfo:      "/userinfo",
    logout:        "/connect/logout"
  },

  // Tempo (em ms) antes do vencimento para acionar o refresh automático
  // Ex: 60000 = renova 1 minuto antes de expirar
  refresh_threshold_ms: 60_000
};

// =====================================================
// Helpers
// =====================================================
const TokenStorage = {
  save(tokens) {
    sessionStorage.setItem("access_token",  tokens.access_token);
    sessionStorage.setItem("token_expiry",  Date.now() + tokens.expires_in * 1000);

    if (tokens.id_token) {
      sessionStorage.setItem("id_token", tokens.id_token);
    }

    // Refresh token: persiste apenas se vier na resposta
    if (tokens.refresh_token) {
      // Usa localStorage para sobreviver a reload de aba
      localStorage.setItem("refresh_token", tokens.refresh_token);
    }
  },

  get() {
    return {
      access_token:  sessionStorage.getItem("access_token"),
      id_token:      sessionStorage.getItem("id_token"),
      refresh_token: localStorage.getItem("refresh_token"),
      expiry:        sessionStorage.getItem("token_expiry")
    };
  },

  clear() {
    sessionStorage.removeItem("access_token");
    sessionStorage.removeItem("id_token");
    sessionStorage.removeItem("token_expiry");
    localStorage.removeItem("refresh_token");
  }
};

// =====================================================
// Auth Service
// =====================================================
const AuthService = {

  // Timer de renovação automática
  _refreshTimer: null,

  // ── Login ─────────────────────────────────────────
  login() {
    const state = this._generateState();
    sessionStorage.setItem("auth_state", state);

    const params = new URLSearchParams({
      response_type: AUTH_CONFIG.response_type,
      client_id:     AUTH_CONFIG.client_id,
      redirect_uri:  AUTH_CONFIG.redirect_uri,
      scope:         AUTH_CONFIG.scope,
      state
      // Sem code_challenge — PKCE desabilitado
    });

    window.location.href =
      AUTH_CONFIG.authority +
      AUTH_CONFIG.endpoints.authorization +
      "?" + params.toString();
  },

  // ── Callback: troca code por tokens ───────────────
  async handleCallback() {
    const params = new URLSearchParams(window.location.search);
    const code   = params.get("code");
    const state  = params.get("state");
    const error  = params.get("error");

    if (error) {
      throw new Error(
        `Erro no callback: ${error} — ${params.get("error_description") ?? ""}`
      );
    }

    if (!code) {
      throw new Error("Nenhum authorization code encontrado na URL.");
    }

    // Valida state (proteção CSRF)
    const savedState = sessionStorage.getItem("auth_state");
    if (state !== savedState) {
      throw new Error("State inválido! Possível ataque CSRF.");
    }
    sessionStorage.removeItem("auth_state");

    const tokens = await this._requestToken({
      grant_type:   "authorization_code",
      code,
      redirect_uri: AUTH_CONFIG.redirect_uri
      // Sem code_verifier — PKCE desabilitado
    });

    TokenStorage.save(tokens);
    this._scheduleRefresh(tokens.expires_in);

    return tokens;
  },

  // ── Refresh Token ──────────────────────────────────
  async refreshToken() {
    const { refresh_token } = TokenStorage.get();

    if (!refresh_token) {
      throw new Error("Nenhum refresh_token disponível. Faça login novamente.");
    }

    console.info("[AuthService] Renovando access_token...");

    try {
      const tokens = await this._requestToken({
        grant_type:    "refresh_token",
        refresh_token
      });

      TokenStorage.save(tokens);
      this._scheduleRefresh(tokens.expires_in);
      console.info("[AuthService] Token renovado com sucesso.");

      // Notifica a aplicação que o token foi atualizado
      window.dispatchEvent(new CustomEvent("tokenRefreshed", { detail: tokens }));

      return tokens;
    } catch (err) {
      console.error("[AuthService] Falha ao renovar token:", err.message);
      // Refresh token expirado ou inválido → força novo login
      this.logout();
      throw err;
    }
  },

  // ── Renovação automática agendada ─────────────────
  _scheduleRefresh(expiresInSeconds) {
    // Cancela timer anterior se existir
    if (this._refreshTimer) {
      clearTimeout(this._refreshTimer);
    }

    const delayMs =
      expiresInSeconds * 1000 - AUTH_CONFIG.refresh_threshold_ms;

    if (delayMs <= 0) {
      // Token já está próximo de expirar, renova imediatamente
      this.refreshToken();
      return;
    }

    console.info(
      `[AuthService] Próxima renovação em ${Math.round(delayMs / 1000)}s`
    );

    this._refreshTimer = setTimeout(() => {
      this.refreshToken();
    }, delayMs);
  },

  // Inicia o agendamento ao recarregar a página com token válido
  scheduleRefreshIfAuthenticated() {
    if (!this.isAuthenticated()) return;

    const { expiry } = TokenStorage.get();
    const remainingMs = parseInt(expiry, 10) - Date.now();

    if (remainingMs > 0) {
      this._scheduleRefresh(remainingMs / 1000);
    }
  },

  // ── Requisição de token (centralizada) ────────────
  async _requestToken(extraParams) {
    const body = new URLSearchParams({
      client_id:     AUTH_CONFIG.client_id,
      client_secret: AUTH_CONFIG.client_secret,   // envia secret no body
      ...extraParams
    });

    const response = await fetch(
      AUTH_CONFIG.authority + AUTH_CONFIG.endpoints.token,
      {
        method:  "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body
      }
    );

    if (!response.ok) {
      const errBody = await response.json().catch(() => ({}));
      throw new Error(
        `Erro na requisição de token [${response.status}]: ` +
        (errBody.error_description ?? errBody.error ?? response.statusText)
      );
    }

    return await response.json();
  },

  // ── UserInfo ───────────────────────────────────────
  async getUserInfo() {
    const { access_token } = TokenStorage.get();

    if (!access_token) {
      throw new Error("Nenhum access_token disponível.");
    }

    const response = await fetch(
      AUTH_CONFIG.authority + AUTH_CONFIG.endpoints.userinfo,
      {
        headers: { Authorization: `Bearer ${access_token}` }
      }
    );

    if (!response.ok) {
      throw new Error(`Erro ao buscar UserInfo [${response.status}]`);
    }

    return await response.json();
  },

  // ── Estado ────────────────────────────────────────
  isAuthenticated() {
    const { expiry, access_token } = TokenStorage.get();
    if (!expiry || !access_token) return false;
    return Date.now() < parseInt(expiry, 10);
  },

  // ── Logout ────────────────────────────────────────
  logout() {
    if (this._refreshTimer) {
      clearTimeout(this._refreshTimer);
      this._refreshTimer = null;
    }

    const { id_token } = TokenStorage.get();
    TokenStorage.clear();

    const params = new URLSearchParams({
      post_logout_redirect_uri: AUTH_CONFIG.post_logout_redirect_uri
    });

    if (id_token) {
      params.set("id_token_hint", id_token);
    }

    window.location.href =
      AUTH_CONFIG.authority +
      AUTH_CONFIG.endpoints.logout +
      "?" + params.toString();
  },

  // ── Helpers ───────────────────────────────────────
  _generateState() {
    const array = new Uint8Array(16);
    crypto.getRandomValues(array);
    return Array.from(array, b => b.toString(16).padStart(2, "0")).join("");
  },

  decodeJwt(token) {
    try {
      const payload = token.split(".")[1];
      const json    = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
      return JSON.parse(json);
    } catch {
      return null;
    }
  }
};