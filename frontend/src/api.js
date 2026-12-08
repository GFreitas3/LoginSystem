/**
 * Cliente da API.
 *
 * - O access token (JWT, 15 min) fica APENAS em memória → não é acessível
 *   a scripts persistentes nem sobrevive a fechar o separador.
 * - O refresh token fica em sessionStorage (apagado ao fechar o separador)
 *   para a sessão sobreviver a um refresh da página.
 * - Quando um pedido devolve 401, o cliente tenta renovar os tokens uma vez
 *   (rotação de refresh tokens) e repete o pedido.
 */
const REFRESH_KEY = 'refresh_token'
let accessToken = null
let refreshPromise = null

export class ApiError extends Error {
  constructor(message, status, headers) {
    super(message)
    this.status = status
    this.headers = headers
  }
}

function formatError(body, status) {
  const d = body?.detail
  if (typeof d === 'string') return d
  if (Array.isArray(d)) {
    // Erros de validação do Pydantic
    return d.map((e) => String(e.msg).replace(/^Value error, /, '')).join(' · ')
  }
  return `Erro ${status}`
}

async function rawRequest(path, { method = 'GET', body, auth = false } = {}) {
  const headers = { 'Content-Type': 'application/json' }
  if (auth && accessToken) headers.Authorization = `Bearer ${accessToken}`
  const res = await fetch(path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  })
  const data = res.status === 204 ? null : await res.json().catch(() => null)
  if (!res.ok) throw new ApiError(formatError(data, res.status), res.status, res.headers)
  return data
}

function storeTokens(t) {
  accessToken = t.access_token
  sessionStorage.setItem(REFRESH_KEY, t.refresh_token)
}

export function clearTokens() {
  accessToken = null
  sessionStorage.removeItem(REFRESH_KEY)
}

export function hasSession() {
  return Boolean(sessionStorage.getItem(REFRESH_KEY))
}

export function getAccessToken() {
  return accessToken
}

/** Renova os tokens. Partilha a mesma promessa entre pedidos simultâneos. */
export async function refreshTokens() {
  const rt = sessionStorage.getItem(REFRESH_KEY)
  if (!rt) throw new ApiError('Sem sessão', 401)
  if (!refreshPromise) {
    refreshPromise = rawRequest('/auth/refresh', { method: 'POST', body: { refresh_token: rt } })
      .then(storeTokens)
      .catch((e) => {
        clearTokens()
        throw e
      })
      .finally(() => {
        refreshPromise = null
      })
  }
  return refreshPromise
}

async function authed(path, opts = {}) {
  if (!accessToken) await refreshTokens()
  try {
    return await rawRequest(path, { ...opts, auth: true })
  } catch (e) {
    if (e.status !== 401) throw e
    await refreshTokens() // access token expirado → renova e tenta de novo
    return rawRequest(path, { ...opts, auth: true })
  }
}

// --- Endpoints ---------------------------------------------------------------
export const api = {
  register: (username, email, password) =>
    rawRequest('/auth/register', { method: 'POST', body: { username, email, password } }),

  async login(username, password, totp_code) {
    const t = await rawRequest('/auth/login', {
      method: 'POST',
      body: { username, password, ...(totp_code ? { totp_code } : {}) },
    })
    storeTokens(t)
    return t
  },

  async logout() {
    const rt = sessionStorage.getItem(REFRESH_KEY)
    clearTokens()
    if (rt) await rawRequest('/auth/logout', { method: 'POST', body: { refresh_token: rt } }).catch(() => {})
  },

  me: () => authed('/users/me'),
  activity: () => authed('/users/me/activity'),
  changePassword: (current_password, new_password) =>
    authed('/users/me/password', { method: 'POST', body: { current_password, new_password } }),

  totpSetup: () => authed('/2fa/setup', { method: 'POST' }),
  totpEnable: (code) => authed('/2fa/enable', { method: 'POST', body: { code } }),
  totpDisable: (code) => authed('/2fa/disable', { method: 'POST', body: { code } }),
}
