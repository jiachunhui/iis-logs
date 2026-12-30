import type {
  AggregateResult, AiOptions, AiPreview, ExportJob, FieldDef, FilterGroup, QueryRequest,
  QueryResponse, SavedFilter, SettingsDto, SitesResponse,
} from './types'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(method: string, url: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json', 'X-IISLogs': '1' } : { 'X-IISLogs': '1' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    credentials: 'same-origin',
    signal,
  })
  if (res.status === 401) {
    throw new ApiError(401, '未登录或会话已过期')
  }
  const text = await res.text()
  let data: any = null
  if (text) {
    try { data = JSON.parse(text) } catch { data = text }
  }
  if (!res.ok) {
    const msg = (data && typeof data === 'object' && (data.error || data.message)) || (typeof data === 'string' && data) || `请求失败（HTTP ${res.status}）`
    throw new ApiError(res.status, msg)
  }
  return data as T
}

export const api = {
  health: () => request<{ status: string; version?: string }>('GET', '/api/health'),
  me: () => request<any>('GET', '/api/auth/me'),
  login: (username: string, password: string) => request<{ username: string }>('POST', '/api/auth/login', { username, password }),
  logout: () => request<{ ok: boolean }>('POST', '/api/auth/logout'),
  setup: (username: string, password: string) => request<{ ok: boolean; username: string }>('POST', '/api/auth/setup', { username, password }),
  changePassword: (oldPassword: string, newPassword: string, newUsername?: string) => request<{ ok: boolean; username?: string }>('POST', '/api/auth/password', { oldPassword, newPassword, newUsername: newUsername || undefined }),

  sites: (signal?: AbortSignal) => request<SitesResponse>('GET', '/api/sites', undefined, signal),
  refreshCatalog: () => request<SitesResponse>('POST', '/api/catalog/refresh'),

  fields: () => request<{ fields: FieldDef[] }>('GET', '/api/fields'),
  lookupIp: (ip: string) => request<import('./types').IpGeoInfo>('GET', `/api/ip/lookup?ip=${encodeURIComponent(ip)}`),
  botsVerify: (items: { ip: string; name: string }[]) =>
    request<{ results: import('./types').BotVerifyResult[] }>('POST', '/api/bots/verify', { items }),
  geoStatus: () => request<{ available: boolean; status: string }>('GET', '/api/geo/status'),
  query: (q: QueryRequest, signal?: AbortSignal) => request<QueryResponse>('POST', '/api/query', q, signal),
  summary: (q: QueryRequest, signal?: AbortSignal) => request<AggregateResult>('POST', '/api/query/summary', q, signal),
  overview: (q: QueryRequest, signal?: AbortSignal, refresh = false) =>
    request<AggregateResult>('POST', `/api/overview${refresh ? '?refresh=1' : ''}`, q, signal),

  exportStart: (q: QueryRequest, format: 'csv' | 'jsonl', columns?: string[]) =>
    request<ExportJob>('POST', '/api/export', { query: q, format, columns }),
  exports: () => request<ExportJob[]>('GET', '/api/exports'),
  exportGet: (id: string) => request<ExportJob>('GET', `/api/exports/${id}`),
  exportCancel: (id: string) => request<{ ok: boolean }>('POST', `/api/exports/${id}/cancel`),
  exportDelete: (id: string) => request<{ ok: boolean }>('DELETE', `/api/exports/${id}`),
  exportDownloadUrl: (id: string) => `/api/exports/${id}/download`,

  savedFilters: () => request<SavedFilter[]>('GET', '/api/filters'),
  saveFilter: (name: string, filter: FilterGroup, site: string) =>
    request<{ id: number }>('POST', '/api/filters', { name, filterJson: JSON.stringify(filter), site }),
  deleteFilter: (id: number) => request<{ ok: boolean }>('DELETE', `/api/filters/${id}`),

  settings: () => request<SettingsDto>('GET', '/api/settings'),
  saveSettings: (body: any) => request<{ ok: boolean }>('POST', '/api/settings', body),

  aiOptions: () => request<AiOptions>('GET', '/api/ai/options'),
  aiTest: () => request<{ ok: boolean; message: string; elapsedMs: number }>('POST', '/api/ai/test'),
  aiPreview: (q: QueryRequest, question: string, mask: boolean) =>
    request<AiPreview>('POST', '/api/ai/preview', { query: q, question, mask }),
  aiFilter: (question: string) => request<{ text: string }>('POST', '/api/ai/filter', { question }),
  audit: (limit = 100) => request<any[]>('GET', `/api/audit?limit=${limit}`),
}

/** 以 SSE 方式调用 AI 分析，逐段回调 content。 */
export async function aiAnalyzeStream(
  q: QueryRequest,
  question: string,
  mask: boolean,
  onChunk: (text: string) => void,
  onDone: (usage: { promptTokens?: number; completionTokens?: number }) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch('/api/ai/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-IISLogs': '1' },
    body: JSON.stringify({ query: q, question, mask, stream: true }),
    credentials: 'same-origin',
    signal,
  })
  if (res.status === 401) throw new ApiError(401, '未登录或会话已过期')
  if (!res.ok || !res.body) {
    const text = await res.text().catch(() => '')
    let msg = `请求失败（HTTP ${res.status}）`
    try { const j = JSON.parse(text); msg = j.error || msg } catch { if (text) msg = text }
    throw new ApiError(res.status, msg)
  }
  const reader = res.body.getReader()
  const decoder = new TextDecoder('utf-8')
  let buffer = ''
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    let idx: number
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim()
      buffer = buffer.slice(idx + 1)
      if (!line.startsWith('data:')) continue
      const data = line.slice(5).trim()
      if (!data) continue
      try {
        const evt = JSON.parse(data)
        if (evt.type === 'chunk') onChunk(evt.content || '')
        else if (evt.type === 'done') onDone({ promptTokens: evt.promptTokens, completionTokens: evt.completionTokens })
        else if (evt.type === 'error') throw new ApiError(500, evt.message || 'AI 分析失败')
      } catch (e) {
        if (e instanceof ApiError) throw e
      }
    }
  }
}
