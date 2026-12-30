export interface FilterCondition {
  field: string
  op: string
  value?: string | null
  values?: string[] | null
}

export interface FilterGroup {
  logic: 'and' | 'or'
  conditions: FilterCondition[]
  groups: FilterGroup[]
}

export interface QueryRequest {
  site?: string
  from?: string
  to?: string
  search?: string
  filter?: FilterGroup
  decodeUrl?: boolean
  sort?: 'asc' | 'desc'
  limit?: number
  cursor?: string
}

export interface LogRow {
  timestamp: string
  site: string
  method: string
  url: string
  uriStem: string
  uriQuery: string
  status?: number
  subStatus?: number
  win32Status?: number
  timeTakenMs?: number
  bytesSent?: number
  bytesReceived?: number
  clientIp: string
  clientLocation?: string
  botCategory?: string
  botLabel?: string
  botName?: string
  isBot?: boolean
  isThreat?: boolean
  threatCategory?: string
  threatLabel?: string
  threatSeverity?: string
  threatReason?: string
  serverIp: string
  port?: number
  username: string
  userAgent: string
  referer: string
  host: string
  protocol: string
  extra?: Record<string, string>
}

export interface CountItem {
  key: string
  count: number
}

export interface TimelinePoint {
  time: string
  count: number
  errors: number
  threat?: number
}

export interface AggregateResult {
  total: number
  scannedLines: number
  malformedLines: number
  scannedFiles: number
  scanComplete: boolean
  status2xx: number
  status3xx: number
  status4xx: number
  status5xx: number
  statusOther: number
  timeMinMs?: number
  timeMaxMs?: number
  timeP50Ms?: number
  timeP95Ms?: number
  timeP99Ms?: number
  timeAvgMs?: number
  topUrls: CountItem[]
  topClientIps: CountItem[]
  topUserAgents: CountItem[]
  topIps: IpStat[]
  botCategoryCounts: CountItem[]
  botStats: BotStat[]
  botRequests: number
  browserRequests: number
  totalBytesSent: number
  uniqueIps: number
  uniqueUrls: number
  siteStats: SiteStat[]
  slowUrls: UrlStat[]
  errorUrls: UrlStat[]
  methodCounts: CountItem[]
  hourCounts: HourStat[]
  notFoundIps: IpStat[]
  threatCount: number
  threatCategories: CountItem[]
  topThreatIps: IpStat[]
  threatSuccessUrls: ThreatUrlStat[]
  threat2xx: number
  threat3xx: number
  threat4xx: number
  threat5xx: number
  threatOther: number
  statusCounts: CountItem[]
  timeline: TimelinePoint[]
  dataMinTime?: string
  dataMaxTime?: string
  elapsedMs?: number
  indexHitFiles?: number
  indexMissFiles?: number
  warnings: string[]
}

export interface SiteStat {
  site: string
  count: number
  errors4xx: number
  errors5xx: number
  bytesSent: number
  avgMs: number
  uniqueIps: number
}

export interface UrlStat {
  url: string
  count: number
  errors: number
  avgMs: number
  maxMs: number
  slowCount: number
  bytesSent: number
}

export interface HourStat {
  hour: number
  count: number
  errors: number
}

export interface IpStat {
  ip: string
  count: number
  errors: number
  location: string
  botCategory: string
  botLabel: string
  botName: string
  userAgent: string
  isBot: boolean
  threatCount?: number
  threatCategory?: string
  threatLabel?: string
  lastTime: string
}

export interface ThreatUrlStat {
  url: string
  count: number
  status: number
  category: string
  label: string
}

export interface BotVerifyResult {
  ip: string
  hostname: string
  hasPtr: boolean
  verified: boolean
  spoofed: boolean
  reason: string
}

export interface BotStat {
  category: string
  label: string
  name: string
  count: number
  errors: number
  uniqueIps: number
  sampleUa: string
}

export interface IpGeoInfo {
  ip: string
  location: string
  country: string
  region: string
  province: string
  city: string
  isp: string
  isPrivate: boolean
}

export interface QueryResponse {
  rows: LogRow[]
  nextCursor?: string
  hasMore: boolean
  aggregate?: AggregateResult
  elapsedMs: number
  scannedFiles: number
  scannedLines: number
  malformedLines: number
  truncated: boolean
  scanComplete: boolean
  warnings: string[]
  timeZone: string
}

export interface SiteSummary {
  id: string
  name: string
  bindings: string[]
  logDir: string
  exists: boolean
  fileCount: number
  totalBytes: number
  minDate?: string
  maxDate?: string
  logFormat: string
}

export interface SitesResponse {
  sites: SiteSummary[]
  discoveryStatus: string
  refreshedUtc: string
  totalFiles: number
  totalBytes: number
}

export interface FieldDef {
  name: string
  label: string
  type: 'string' | 'number' | 'time'
  ops: string[]
}

export interface ExportJob {
  id: string
  format: string
  status: 'queued' | 'running' | 'done' | 'failed' | 'canceled'
  createdUtc: string
  completedUtc?: string
  matched: number
  maxRows: number
  truncated: boolean
  fileName: string
  fileSize: number
  error?: string
}

export interface SavedFilter {
  id: number
  name: string
  filterJson: string
  site: string
  createdAt: string
}

export interface AiOptions {
  baseUrl: string
  model: string
  hasApiKey: boolean
  apiKeySource: 'config' | 'env' | 'none'
  timeoutSeconds: number
  maxTokens: number
  sampleRows: number
}

export interface AiPreview {
  context: string
  sampleCount: number
  totalMatched: number
  approxChars: number
  approxTokens: number
  systemPrompt: string
  userPrompt: string
  warnings: string[]
}

export interface SettingsDto {
  server: {
    listen: string
    tlsCert: string
    tlsKey: string
    sessionIdleMinutes: number
  }
  logDirs: string[]
  iisConfigPath: string
  timeZone: string
  export: { maxRows: number }
  ai: AiOptions
  query: {
    scanConcurrency: number
    timeoutSeconds: number
    maxLineLength: number
    fileCacheSeconds: number
    maxScanFiles: number
  }
  geo?: { enable: boolean; xdbPath: string }
  threat?: { enable: boolean; countScanner: boolean; ignorePaths: string[]; ignoreIps: string[]; ignoreSites: string[] }
  hasAdmin: boolean
  adminUsername: string
  configured: boolean
}
