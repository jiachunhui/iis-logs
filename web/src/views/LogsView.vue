<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount, watch, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import { NDatePicker, NSelect, NInput, NModal, NDrawer, NDrawerContent, NButton, useMessage } from 'naive-ui'
import { api, ApiError } from '../api'
import type {
  AggregateResult, ExportJob, FieldDef, FilterCondition, FilterGroup, LogRow,
  QueryResponse, SavedFilter, SiteSummary,
} from '../api/types'
import { useQueryStore, fmtLocal } from '../stores/query'

const q = useQueryStore()
const router = useRouter()
const message = useMessage()

const sites = ref<SiteSummary[]>([])
const sitesLoading = ref(false)
const fields = ref<FieldDef[]>([])
const savedFilters = ref<SavedFilter[]>([])

const loading = ref(false)
const loadingMore = ref(false)
const error = ref('')
const rows = ref<LogRow[]>([])
const nextCursor = ref<string | null>(null)
const hasMore = ref(false)
const agg = ref<AggregateResult | null>(null)
const elapsedMs = ref(0)
const summaryElapsedMs = ref(0)
const warnings = ref<string[]>([])
let controller: AbortController | null = null
let moreController: AbortController | null = null
let querySeq = 0

// 站点与时间
const siteOptions = computed(() => [
  { label: `全部站点（${sites.value.reduce((s, x) => s + x.fileCount, 0)} 个文件）`, value: 'all' },
  ...sites.value.map(s => ({ label: `${s.name}（${s.fileCount} 个文件）`, value: s.id })),
])
const dateRange = ref<[number, number] | null>(null)
const rangePreset = ref<'today' | 'yesterday' | '7d' | '30d' | 'all' | 'custom'>('7d')

function applyPreset(kind: typeof rangePreset.value) {
  rangePreset.value = kind
  if (kind === 'custom') return
  q.setRange(kind)
  if (kind === 'all') { dateRange.value = null; return }
  const from = new Date(q.from.replace(' ', 'T')).getTime()
  const to = new Date(q.to.replace(' ', 'T')).getTime()
  dateRange.value = [from, to]
}

function onDateChange(v: [number, number] | null) {
  dateRange.value = v
  if (!v) { q.from = ''; q.to = ''; rangePreset.value = 'all'; return }
  rangePreset.value = 'custom'
  q.from = fmtLocal(new Date(v[0]))
  q.to = fmtLocal(new Date(v[1]))
}

const dateShortcuts = computed(() => {
  const mk = (kind: 'today' | 'yesterday' | '7d' | '30d') => () => {
    applyPreset(kind)
    const now = Date.now()
    return (dateRange.value || [now - 3600_000, now]) as [number, number]
  }
  return { 今天: mk('today'), 昨天: mk('yesterday'), 近7天: mk('7d'), 近30天: mk('30d') }
})

// 过滤条件构建器
const builderOpen = ref(false)
const newCond = ref<FilterCondition>({ field: 'status', op: 'gte', value: '' })
const fieldOptions = computed(() => fields.value.map(f => ({ label: `${f.label}（${f.name}）`, value: f.name })))
const opOptions = computed(() => {
  const def = fields.value.find(f => f.name === newCond.value.field)
  const ops = def?.ops || ['eq', 'ne', 'contains']
  return ops.map(o => ({ label: opLabel(o), value: o }))
})
const opLabels: Record<string, string> = {
  eq: '等于', ne: '不等于', contains: '包含', not_contains: '不包含', starts_with: '开头是', ends_with: '结尾是',
  regex: '正则匹配', not_regex: '正则不匹配', in: '在列表中', not_in: '不在列表中',
  gt: '大于', gte: '大于等于', lt: '小于', lte: '小于等于', exists: '有值', missing: '为空',
}
function opLabel(op: string) { return opLabels[op] || op }
const opNeedsValue = computed(() => !['exists', 'missing'].includes(newCond.value.op))
const opIsList = computed(() => ['in', 'not_in'].includes(newCond.value.op))

watch(() => newCond.value.field, () => {
  const def = fields.value.find(f => f.name === newCond.value.field)
  if (def && !def.ops.includes(newCond.value.op)) newCond.value.op = def.ops[0] || 'eq'
})

function addCondition() {
  const c = newCond.value
  if (!c.field || !c.op) return
  const cond: FilterCondition = { field: c.field, op: c.op }
  if (opNeedsValue.value) {
    if (opIsList.value) {
      const vals = (c.value || '').split(/[,，]/).map(s => s.trim()).filter(Boolean)
      if (!vals.length) { message.warning('请输入至少一个值，用逗号分隔'); return }
      cond.values = vals
    } else {
      if (!(c.value ?? '').toString().trim()) { message.warning('请输入条件值'); return }
      cond.value = String(c.value).trim()
    }
  }
  q.filter.conditions.push(cond)
  newCond.value = { ...newCond.value, value: '' }
}

function conditionText(c: FilterCondition) {
  const def = fields.value.find(f => f.name === c.field)
  const label = def?.label || c.field
  if (c.op === 'exists' || c.op === 'missing') return `${label} ${opLabel(c.op)}`
  const val = c.values ? c.values.join(', ') : (c.value ?? '')
  return `${label} ${opLabel(c.op)} ${val}`
}

// 快捷过滤：每项独立开关，可与不同维度的条件叠加（如 5xx + 慢请求 + 搜索引擎）；
// 同一维度互斥（5xx 与 4xx、搜索引擎与 AI 爬虫等），再次点击同一项取消。
const quickDefs: Record<string, FilterCondition> = {
  '5xx': { field: 'status_class', op: 'eq', value: '5xx' },
  '4xx': { field: 'status_class', op: 'eq', value: '4xx' },
  'slow': { field: 'time_taken', op: 'gt', value: '1000' },
  'slow5': { field: 'time_taken', op: 'gt', value: '5000' },
  'post': { field: 'method', op: 'eq', value: 'POST' },
  'static': { field: 'uri_stem', op: 'regex', value: '\\.(js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|map)$' },
  'search': { field: 'bot_category', op: 'eq', value: 'search' },
  'ai': { field: 'bot_category', op: 'eq', value: 'ai' },
  'bot': { field: 'is_bot', op: 'eq', value: 'true' },
  'human': { field: 'is_bot', op: 'eq', value: 'false' },
  'noref': { field: 'referer', op: 'missing' },
  'threat': { field: 'is_threat', op: 'eq', value: 'true' },
}
// 每个快捷项所属维度：同维度内互斥
const quickGroupOf: Record<string, string> = {
  '5xx': 'status_class', '4xx': 'status_class',
  'slow': 'time_taken', 'slow5': 'time_taken',
  'post': 'method', 'static': 'uri_stem',
  'search': 'bot', 'ai': 'bot', 'bot': 'bot', 'human': 'bot',
  'noref': 'referer', 'threat': 'is_threat',
}
const quickActive = computed(() => {
  const active = new Set<string>()
  for (const c of q.filter.conditions) {
    for (const [kind, def] of Object.entries(quickDefs)) {
      if (c.field === def.field && c.op === def.op && c.value === def.value) active.add(kind)
    }
  }
  return active
})

function quickFilter(kind: string) {
  const def = quickDefs[kind]
  if (!def) return
  if (quickActive.value.has(kind)) {
    q.filter.conditions = q.filter.conditions.filter(c =>
      !(c.field === def.field && c.op === def.op && c.value === def.value))
    runQuery()
    return
  }
  // 清掉同维度的其他快捷条件（不影响其他维度的条件）
  const group = quickGroupOf[kind]
  q.filter.conditions = q.filter.conditions.filter(c => {
    const field = FieldCatalogNormalize(c.field)
    if (group === 'bot') return field !== 'bot_category' && field !== 'is_bot'
    return field !== group
  })
  q.filter.conditions.push({ ...def })
  runQuery()
}

// 与后端字段别名保持一致，避免用户手写的别名条件未被识别
function FieldCatalogNormalize(field: string) {
  const f = (field || '').trim().toLowerCase()
  const aliases: Record<string, string> = {
    'status-code': 'status_class', 'statusclass': 'status_class',
    'duration': 'time_taken', 'timetaken': 'time_taken', 'time-taken': 'time_taken',
    'uri': 'uri_stem', 'path': 'uri_stem', 'cs-uri-stem': 'uri_stem',
    'client-type': 'bot_category', 'clienttype': 'bot_category', 'bot': 'bot_category',
    'isbot': 'is_bot', 'is-bot': 'is_bot',
  }
  return aliases[f] || f
}

// 手动删除/清空条件时快捷高亮会自动随条件变化（quickActive 为计算属性）
function removeCondition(i: number) {
  q.filter.conditions.splice(i, 1)
}

// 当前所有生效的过滤条件（站点、时间、搜索、自定义条件），常驻展示，便于一眼看清
const activeChips = computed(() => {
  const list: { key: string; label: string; title?: string; remove: () => void }[] = []
  if (q.site !== 'all') {
    const name = sites.value.find(s => s.id === q.site)?.name || q.site
    list.push({ key: 'site', label: `站点：${name}`, remove: () => { q.site = 'all'; runQuery() } })
  }
  if (q.from || q.to) {
    list.push({
      key: 'range',
      label: `时间：${q.from || '最早'} ~ ${q.to || '最新'}`,
      remove: () => { q.from = ''; q.to = ''; dateRange.value = null; rangePreset.value = 'all'; runQuery() },
    })
  }
  if (q.search.trim()) {
    list.push({ key: 'search', label: `搜索：${q.search.trim()}`, remove: () => { q.search = ''; runQuery() } })
  }
  q.filter.conditions.forEach((c, i) => {
    const text = conditionText(c)
    list.push({
      key: 'cond-' + i,
      label: text,
      title: text,
      remove: () => { q.filter.conditions.splice(i, 1); runQuery() },
    })
  })
  return list
})

function resetAllFilters() {
  q.site = 'all'
  q.from = ''
  q.to = ''
  q.search = ''
  q.filter = { logic: 'and', conditions: [], groups: [] }
  dateRange.value = null
  rangePreset.value = 'all'
  runQuery()
}

function clearAllConditions() {
  q.clearFilter()
  runQuery()
}

function filterByIp(ip: string) {
  q.filter.conditions = q.filter.conditions.filter(c => c.field !== 'client_ip')
  q.filter.conditions.push({ field: 'client_ip', op: 'eq', value: ip })
  runQuery()
}

function filterByBotCategory(cat: string) {
  q.filter.conditions = q.filter.conditions.filter(c => c.field !== 'bot_category' && c.field !== 'is_bot')
  q.filter.conditions.push({ field: 'bot_category', op: 'eq', value: cat })
  runQuery()
}

// 非法请求：快捷开关 + 按类型/IP 下钻
function toggleThreat() { quickFilter('threat') }
function filterByThreatCategory(cat?: string) {
  q.filter.conditions = q.filter.conditions.filter(c => c.field !== 'threat_category')
  if (cat) q.filter.conditions.push({ field: 'threat_category', op: 'eq', value: cat })
  else q.filter.conditions.push({ field: 'is_threat', op: 'eq', value: 'true' })
  runQuery()
}
const threatCategories = computed(() => agg.value?.threatCategories || [])
const threatTotal = computed(() => agg.value?.threatCount || 0)
const threatPanelOpen = ref(false)
const topThreatIps = computed(() => agg.value?.topThreatIps || [])
const threatSuccessUrls = computed(() => agg.value?.threatSuccessUrls || [])
const scannerCountOn = ref(true)
const scanning = ref(false)
// 一键降噪：关闭「扫描探测计入非法请求总数」（保留忽略清单等其它 threat 配置）
async function setScannerCount(on: boolean) {
  scanning.value = true
  try {
    const s = await api.settings()
    const t = s.threat || { enable: true, countScanner: true, ignorePaths: [], ignoreIps: [], ignoreSites: [] }
    await api.saveSettings({ threat: { ...t, countScanner: on } })
    scannerCountOn.value = on
    message.success(on ? '已恢复：扫描探测计入非法请求' : '已降噪：扫描探测不再计入非法请求（仍可点「全部」或按 threat_category=scanner 单查）')
    await runSummaryOnly()
  } catch (e: any) { message.error(e instanceof ApiError ? e.message : '操作失败') }
  finally { scanning.value = false }
}
function viewThreatUrl(u: string) {
  threatPanelOpen.value = false
  q.filter.conditions = q.filter.conditions.filter(c => FieldCatalogNormalize(c.field) !== 'url')
  q.filter.conditions.push({ field: 'url', op: 'contains', value: u.length > 60 ? u.slice(0, 60) : u })
  runQuery()
}
async function openThreatPanel() {
  threatPanelOpen.value = true
  try { const s = await api.settings(); scannerCountOn.value = s.threat?.countScanner ?? true } catch { /* ignore */ }
}
async function runSummaryOnly() {
  try {
    const a = await api.summary(q.buildQuery({ limit: 1, cursor: undefined }))
    agg.value = a
  } catch { /* ignore */ }
}
// 爬虫真伪 PTR 反查
const botVerify = ref<Record<string, any>>({})
const verifyingBots = ref(false)
async function verifyBots() {
  const list = (agg.value?.topIps || []).filter(i => (i.botCategory === 'search' || i.botCategory === 'ai') && i.ip).slice(0, 30)
  if (!list.length) { message.info('当前结果没有搜索引擎/AI 爬虫 IP 可校验'); return }
  verifyingBots.value = true
  try {
    const res = await api.botsVerify(list.map(i => ({ ip: i.ip, name: i.botName || i.botLabel })))
    const map: Record<string, any> = {}
    for (const r of res.results) map[r.ip] = r
    botVerify.value = map
  } catch (e: any) { message.error(e instanceof ApiError ? e.message : '反查失败') }
  finally { verifyingBots.value = false }
}
function viewThreatCategory(cat: string) { threatPanelOpen.value = false; filterByThreatCategory(cat) }
function viewThreatIp(ip: string) { threatPanelOpen.value = false; filterByIp(ip) }
// 在「非法请求」基础上再按返回结果下钻（200/2xx = 大概率被后端处理，重点看）
function viewThreatStatus(sc: string) {
  threatPanelOpen.value = false
  q.filter.conditions = q.filter.conditions.filter(c => {
    const f = FieldCatalogNormalize(c.field)
    return f !== 'is_threat' && f !== 'status_class'
  })
  q.filter.conditions.push({ field: 'is_threat', op: 'eq', value: 'true' })
  q.filter.conditions.push({ field: 'status_class', op: 'eq', value: sc })
  runQuery()
}
const threatStatusItems = computed(() => {
  const a = agg.value
  if (!a) return []
  return [
    { key: '2xx', label: '2xx 成功', count: a.threat2xx || 0, hint: '请求被后端正常处理，最可能是真正命中的攻击，重点排查', tone: 'danger' },
    { key: '5xx', label: '5xx 报错', count: a.threat5xx || 0, hint: 'payload 进入代码并报错，可能触发了异常/注入', tone: 'danger' },
    { key: '3xx', label: '3xx 跳转', count: a.threat3xx || 0, hint: '被重定向（登录/跳转），多未真正执行', tone: 'warn' },
    { key: '4xx', label: '4xx 拒绝', count: a.threat4xx || 0, hint: '多为被拦截 / 路径不存在（403/404），通常已挡下', tone: 'ok' },
  ]
})

// 保存过滤器
const saveModal = ref(false)
const saveName = ref('')

async function loadSaved() {
  try { savedFilters.value = await api.savedFilters() } catch { /* ignore */ }
}
async function doSaveFilter() {
  if (!saveName.value.trim()) { message.warning('请输入名称'); return }
  try {
    await api.saveFilter(saveName.value.trim(), q.filter, q.site)
    message.success('已保存')
    saveModal.value = false
    saveName.value = ''
    loadSaved()
  } catch (e: any) { message.error(e.message || '保存失败') }
}
function applySaved(sf: SavedFilter) {
  try {
    const g = JSON.parse(sf.filterJson) as FilterGroup
    q.applyFilterGroup(g)
    if (sf.site) q.site = sf.site
    runQuery()
  } catch { message.error('过滤器数据损坏') }
}
async function deleteSaved(sf: SavedFilter) {
  try { await api.deleteFilter(sf.id); loadSaved() } catch { /* ignore */ }
}

// 查询
async function runQuery(reset = true) {
  controller?.abort()
  moreController?.abort()
  controller = new AbortController()
  const seq = ++querySeq
  loading.value = true
  error.value = ''
  rows.value = []
  nextCursor.value = null
  hasMore.value = false
  agg.value = null
  warnings.value = []
  // 统计与明细并行：明细先返回首屏，统计在后台完成后刷新
  api.summary(q.buildQuery({ limit: 1, cursor: undefined }), controller.signal)
    .then(a => {
      if (seq === querySeq) {
        agg.value = a
        summaryElapsedMs.value = a.elapsedMs || 0
        if (a.warnings?.length) warnings.value = [...new Set([...warnings.value, ...a.warnings])]
      }
    })
    .catch(() => { /* 统计失败不阻塞明细 */ })
  try {
    const res: QueryResponse = await api.query(q.buildQuery({ limit: q.limit }), controller.signal)
    if (seq !== querySeq) return
    rows.value = res.rows
    nextCursor.value = res.nextCursor || null
    hasMore.value = res.hasMore
    elapsedMs.value = res.elapsedMs
    warnings.value = res.warnings || []
    scrollTop.value = 0
    if (viewport.value) viewport.value.scrollTop = 0
  } catch (e: any) {
    if (e?.name === 'AbortError') return
    if (seq !== querySeq) return
    error.value = e instanceof ApiError ? e.message : '查询失败'
  } finally {
    if (seq === querySeq) loading.value = false
  }
}

async function loadMore() {
  if (!nextCursor.value || loadingMore.value) return
  moreController?.abort()
  moreController = new AbortController()
  loadingMore.value = true
  try {
    const res = await api.query(q.buildQuery({ limit: q.limit, cursor: nextCursor.value }), moreController.signal)
    rows.value.push(...res.rows)
    nextCursor.value = res.nextCursor || null
    hasMore.value = res.hasMore
    if (res.warnings?.length) warnings.value = [...new Set([...warnings.value, ...res.warnings])]
  } catch (e: any) {
    if (e?.name === 'AbortError') return
    message.error(e instanceof ApiError ? e.message : '加载更多失败')
  } finally {
    loadingMore.value = false
  }
}

// 虚拟滚动表格
const scrollTop = ref(0)
const viewport = ref<HTMLElement | null>(null)
const ROW_HEIGHT = 38
const viewportHeight = ref(600)
let resizeObs: ResizeObserver | null = null

const visibleRows = computed(() => {
  const total = rows.value.length
  const buffer = 8
  const start = Math.max(0, Math.floor(scrollTop.value / ROW_HEIGHT) - buffer)
  const count = Math.ceil(viewportHeight.value / ROW_HEIGHT) + buffer * 2
  const end = Math.min(total, start + count)
  return { start, end, items: rows.value.slice(start, end) }
})

function onScroll(e: Event) {
  const el = e.target as HTMLElement
  scrollTop.value = el.scrollTop
  if (hasMore.value && !loadingMore.value && nextCursor.value && el.scrollTop + el.clientHeight >= el.scrollHeight - 300) {
    loadMore()
  }
}

function statusClass(s?: number) {
  if (!s) return 'status-0'
  if (s >= 500) return 'status-5'
  if (s >= 400) return 'status-4'
  if (s >= 300) return 'status-3'
  return 'status-2'
}

// 详情抽屉
const detail = ref<LogRow | null>(null)
const detailOpen = ref(false)
function openDetail(r: LogRow) { detail.value = r; detailOpen.value = true }

function filterBy(field: string, value: string) {
  detailOpen.value = false
  q.filter.conditions = q.filter.conditions.filter(c => !(c.field === field && c.op === 'eq' && c.value === value))
  q.filter.conditions.push({ field, op: 'eq', value })
  runQuery()
}

function copyText(text: string) {
  navigator.clipboard?.writeText(text).then(() => message.success('已复制')).catch(() => message.error('复制失败'))
}

// 导出
const exportOpen = ref(false)
const exportFormat = ref<'csv' | 'jsonl'>('csv')
const exportJob = ref<ExportJob | null>(null)
const exportJobs = ref<ExportJob[]>([])
const exporting = ref(false)
const exportColumns = ref<string[]>([
  'timestamp', 'site', 'method', 'url', 'status', 'substatus', 'time_taken', 'bytes_sent',
  'bytes_received', 'client_ip', 'client_location', 'bot_name', 'server_ip', 'port', 'username', 'user_agent', 'referer', 'host', 'protocol',
])
const allColumns = [
  { value: 'timestamp', label: '时间' }, { value: 'site', label: '站点' }, { value: 'method', label: '方法' },
  { value: 'url', label: 'URL' }, { value: 'status', label: '状态码' }, { value: 'substatus', label: '子状态' },
  { value: 'time_taken', label: '耗时' }, { value: 'bytes_sent', label: '发送字节' }, { value: 'bytes_received', label: '接收字节' },
  { value: 'client_ip', label: '客户端 IP' }, { value: 'client_location', label: 'IP 归属地' }, { value: 'bot_name', label: '客户端类型' },
  { value: 'server_ip', label: '服务器 IP' }, { value: 'port', label: '端口' },
  { value: 'username', label: '用户名' }, { value: 'user_agent', label: 'User-Agent' }, { value: 'referer', label: 'Referer' },
  { value: 'host', label: 'Host' }, { value: 'protocol', label: '协议' },
]
// IP / 爬虫分析面板
const ipPanelOpen = ref(false)
const ipPanelTab = ref<'ips' | 'bots'>('ips')
const ipFilter = ref('')
const ipCategory = ref('all')
const ipLookupText = ref('')
const ipLookupResult = ref<any>(null)
const ipLookupLoading = ref(false)
const botCategoryOptions = [
  { value: 'all', label: '全部类型' },
  { value: 'search', label: '搜索引擎' },
  { value: 'ai', label: 'AI 爬虫' },
  { value: 'seo', label: 'SEO/采集' },
  { value: 'monitor', label: '可用性监控' },
  { value: 'script', label: '脚本/程序' },
  { value: 'browser', label: '普通浏览器' },
  { value: 'other', label: '其他' },
]
const filteredIps = computed(() => {
  const list = agg.value?.topIps || []
  const kw = ipFilter.value.trim().toLowerCase()
  return list.filter(x => {
    if (ipCategory.value === 'search' && !(x.botCategory === 'search' || x.botCategory === 'ai')) return false
    if (ipCategory.value !== 'all' && ipCategory.value !== 'search' && x.botCategory !== ipCategory.value) return false
    if (!kw) return true
    return x.ip.toLowerCase().includes(kw) || (x.location || '').toLowerCase().includes(kw) ||
      (x.botName || '').toLowerCase().includes(kw) || (x.userAgent || '').toLowerCase().includes(kw)
  })
})
const searchBotStats = computed(() => (agg.value?.botStats || []).filter(b => b.category === 'search' || b.category === 'ai'))
function openIpPanel() {
  ipPanelOpen.value = true
  ipFilter.value = ''
  ipCategory.value = 'all'
  ipLookupResult.value = null
  ipLookupText.value = ''
}
async function lookupIp() {
  const ip = ipLookupText.value.trim()
  if (!ip) return
  ipLookupLoading.value = true
  try {
    ipLookupResult.value = await api.lookupIp(ip)
  } catch (e: any) {
    message.error(e instanceof ApiError ? e.message : '查询失败')
  } finally {
    ipLookupLoading.value = false
  }
}
function viewIpLogs(ip: string) {
  ipPanelOpen.value = false
  filterByIp(ip)
}
function viewBotCategoryLogs(cat: string) {
  ipPanelOpen.value = false
  filterByBotCategory(cat)
}
let pollTimer: number | null = null

async function openExport() {
  exportOpen.value = true
  exportJob.value = null
  try { exportJobs.value = await api.exports() } catch { /* ignore */ }
}
async function startExport() {
  exporting.value = true
  try {
    const job = await api.exportStart(q.buildQuery({ limit: undefined, cursor: undefined }), exportFormat.value, exportColumns.value)
    exportJob.value = job
    pollExport(job.id)
  } catch (e: any) {
    message.error(e instanceof ApiError ? e.message : '导出失败')
  } finally {
    exporting.value = false
  }
}
function pollExport(id: string) {
  stopPoll()
  pollTimer = window.setInterval(async () => {
    try {
      const job = await api.exportGet(id)
      exportJob.value = job
      if (job.status === 'done' || job.status === 'failed' || job.status === 'canceled') {
        stopPoll()
        if (job.status === 'done') message.success('导出完成')
        else if (job.status === 'failed') message.error(job.error || '导出失败')
      }
    } catch { stopPoll() }
  }, 800)
}
function stopPoll() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null }
}
async function cancelExport(id: string) {
  try { await api.exportCancel(id) } catch { /* ignore */ }
}
async function deleteExport(id: string) {
  try { await api.exportDelete(id); exportJobs.value = await api.exports() } catch { /* ignore */ }
}
function fmtSize(n: number) {
  if (n < 1024) return n + ' B'
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB'
  return (n / 1024 / 1024).toFixed(2) + ' MB'
}

// AI 快捷
function goAi() {
  router.push('/ai')
}

// 初始化
onMounted(async () => {
  if (!q.from && !q.to) applyPreset('7d')
  else if (q.from && q.to) {
    rangePreset.value = 'custom'
    dateRange.value = [new Date(q.from.replace(' ', 'T')).getTime(), new Date(q.to.replace(' ', 'T')).getTime()]
  }
  loadSites()
  loadFields()
  loadSaved()
  await nextTick()
  if (viewport.value) {
    viewportHeight.value = viewport.value.clientHeight || 600
    resizeObs = new ResizeObserver(() => {
      if (viewport.value) viewportHeight.value = viewport.value.clientHeight
    })
    resizeObs.observe(viewport.value)
  }
  runQuery()
})
onBeforeUnmount(() => {
  controller?.abort()
  moreController?.abort()
  stopPoll()
  resizeObs?.disconnect()
})

async function loadSites() {
  sitesLoading.value = true
  try {
    const res = await api.sites()
    sites.value = res.sites
    if (q.site !== 'all' && !res.sites.some(s => s.id === q.site)) q.site = 'all'
  } catch (e: any) { message.error(e.message || '加载站点失败') }
  finally { sitesLoading.value = false }
}
async function loadFields() {
  try { fields.value = (await api.fields()).fields } catch { /* ignore */ }
}
async function refreshCatalog() {
  try {
    const res = await api.refreshCatalog()
    sites.value = res.sites
    message.success(`已刷新：${res.sites.length} 个站点，${res.totalFiles} 个日志文件`)
  } catch (e: any) { message.error(e.message || '刷新失败') }
}

function fmtMs(n?: number) { return n == null ? '-' : n >= 1000 ? (n / 1000).toFixed(2) + ' s' : n + ' ms' }
function fmtNum(n?: number) { return n == null ? '-' : n.toLocaleString('zh-CN') }
</script>

<template>
  <div class="page logs-page">
    <!-- 顶部筛选区 -->
    <div class="panel filter-panel">
      <div class="filter-row">
        <NSelect v-model:value="q.site" :options="siteOptions" :loading="sitesLoading" style="width: 220px" filterable @update:value="runQuery()" />
        <NDatePicker
          :value="dateRange" type="datetimerange" clearable size="medium"
          :shortcuts="dateShortcuts"
          @update:value="onDateChange" style="width: 340px"
        />
        <NInput v-model:value="q.search" placeholder="全文搜索：URL / IP / UA / 状态码…" clearable style="flex: 1; min-width: 160px" @keyup.enter="runQuery()" />
        <NButton type="primary" :loading="loading" @click="runQuery()">查询</NButton>
      </div>
      <div class="filter-row" style="margin-top: 10px">
        <div class="row wrap grow" style="gap: 8px">
          <span class="muted small" style="margin-right: 2px">快捷过滤</span>
          <button class="chip" :class="{ active: quickActive.has('5xx') }" @click="quickFilter('5xx')">5xx</button>
          <button class="chip" :class="{ active: quickActive.has('4xx') }" @click="quickFilter('4xx')">4xx</button>
          <button class="chip" :class="{ active: quickActive.has('slow') }" @click="quickFilter('slow')">慢请求 &gt;1s</button>
          <button class="chip" :class="{ active: quickActive.has('slow5') }" @click="quickFilter('slow5')">慢请求 &gt;5s</button>
          <button class="chip" :class="{ active: quickActive.has('post') }" @click="quickFilter('post')">POST</button>
          <button class="chip" :class="{ active: quickActive.has('static') }" @click="quickFilter('static')">静态资源</button>
          <button class="chip" :class="{ active: quickActive.has('noref') }" @click="quickFilter('noref')">无来源页</button>
          <span class="divider"></span>
          <button class="chip chip-bot" :class="{ active: quickActive.has('search') }" @click="quickFilter('search')">搜索引擎</button>
          <button class="chip chip-bot" :class="{ active: quickActive.has('ai') }" @click="quickFilter('ai')">AI 爬虫</button>
          <button class="chip chip-bot" :class="{ active: quickActive.has('bot') }" @click="quickFilter('bot')">非浏览器</button>
          <button class="chip chip-bot" :class="{ active: quickActive.has('human') }" @click="quickFilter('human')">仅浏览器</button>
          <span class="divider"></span>
          <button class="chip chip-threat" :class="{ active: quickActive.has('threat') }" @click="toggleThreat">⚠ 非法请求<template v-if="threatTotal"> {{ fmtNum(threatTotal) }}</template></button>
          <span class="divider"></span>
          <button class="chip" :class="{ active: builderOpen }" @click="builderOpen = !builderOpen">+ 自定义条件</button>
          <button class="chip" @click="saveModal = true">保存过滤器</button>
          <select v-if="savedFilters.length" class="saved-select" @change="(e: any) => { const f = savedFilters.find(s => s.id == e.target.value); if (f) applySaved(f); e.target.value = '' }">
            <option value="">已保存的过滤器…</option>
            <option v-for="sf in savedFilters" :key="sf.id" :value="sf.id">{{ sf.name }}</option>
          </select>
          <button v-if="savedFilters.length" class="chip" @click="savedFilters = []" title="隐藏已保存列表">×</button>
        </div>
        <div class="row" style="gap: 12px">
          <button class="link-btn" @click="refreshCatalog" title="重新扫描日志文件">刷新文件</button>
          <label class="check-label">
            <input type="checkbox" v-model="q.decodeUrl" @change="runQuery()" /> URL 解码
          </label>
        </div>
      </div>

      <!-- 当前生效的过滤条件 -->
      <div v-if="activeChips.length" class="active-filter-bar">
        <span class="muted small">当前条件（{{ activeChips.length }}）：</span>
        <span v-for="chip in activeChips" :key="chip.key" class="cond-tag" :title="chip.title || chip.label">
          <span class="cond-text">{{ chip.label }}</span>
          <button class="cond-x" title="移除此条件" @click="chip.remove()">×</button>
        </span>
        <button class="chip reset-chip" @click="resetAllFilters">重置全部</button>
      </div>

      <!-- 条件构建器 -->
      <div v-if="builderOpen" class="builder">
        <div class="row wrap">
          <span class="muted small">条件关系</span>
          <div class="seg small-seg">
            <button class="seg-btn" :class="{ active: q.filter.logic === 'and' }" @click="q.filter.logic = 'and'">全部满足 AND</button>
            <button class="seg-btn" :class="{ active: q.filter.logic === 'or' }" @click="q.filter.logic = 'or'">任一满足 OR</button>
          </div>
        </div>
        <div class="row wrap" style="margin-top: 10px">
          <NSelect v-model:value="newCond.field" :options="fieldOptions" style="width: 220px" filterable />
          <NSelect v-model:value="newCond.op" :options="opOptions" style="width: 150px" />
          <NInput v-if="opNeedsValue" v-model:value="newCond.value" :placeholder="opIsList ? '多个值用逗号分隔' : (newCond.op === 'regex' ? '正则表达式' : '条件值')" style="flex: 1; min-width: 180px" @keyup.enter="addCondition" />
          <NButton type="primary" secondary @click="addCondition">添加条件</NButton>
          <NButton quaternary @click="runQuery()">应用并查询</NButton>
        </div>
        <div v-if="q.filter.conditions.length" class="cond-list">
          <span class="muted small">当前条件（{{ q.filter.logic === 'or' ? 'OR' : 'AND' }}）：</span>
          <span v-for="(c, i) in q.filter.conditions" :key="i" class="cond-tag">
            {{ conditionText(c) }}
            <button class="cond-x" @click="removeCondition(i)">×</button>
          </span>
          <button class="chip" @click="clearAllConditions()">清空条件</button>
        </div>
      </div>

      <!-- 已保存过滤器列表（展开） -->
      <div v-if="savedFilters.length && !builderOpen" class="saved-list">
        <span class="muted small">已保存：</span>
        <span v-for="sf in savedFilters" :key="sf.id" class="cond-tag">
          <a href="javascript:;" @click="applySaved(sf)">{{ sf.name }}</a>
          <button class="cond-x" @click="deleteSaved(sf)">×</button>
        </span>
      </div>
    </div>

    <!-- 统计摘要 -->
    <div v-if="agg" class="summary-bar">
      <div class="sum-item">
        <span class="sum-label">匹配请求</span>
        <span class="sum-value">{{ fmtNum(agg.total) }}</span>
      </div>
      <div class="sum-item">
        <span class="sum-label">5xx</span>
        <span class="sum-value" :class="{ 'text-red': agg.status5xx > 0 }">{{ fmtNum(agg.status5xx) }}</span>
      </div>
      <div class="sum-item">
        <span class="sum-label">4xx</span>
        <span class="sum-value" :class="{ 'text-amber': agg.status4xx > 0 }">{{ fmtNum(agg.status4xx) }}</span>
      </div>
      <div class="sum-item" title="搜索引擎、AI 爬虫、SEO 采集、监控、脚本程序等非浏览器请求">
        <span class="sum-label">非浏览器请求</span>
        <span class="sum-value" :class="{ 'text-purple': agg.botRequests > 0 }">{{ fmtNum(agg.botRequests) }}</span>
      </div>
      <div class="sum-item" title="命中 SQL 注入 / XSS / 目录穿越 / 命令注入 / WebShell / 扫描探测等攻击特征的请求">
        <span class="sum-label">非法请求</span>
        <span class="sum-value clickable" :class="threatTotal ? 'text-red' : ''" @click="threatTotal ? openThreatPanel() : toggleThreat()">{{ fmtNum(threatTotal) }}</span>
      </div>
      <div class="sum-item">
        <span class="sum-label">P95 耗时</span>
        <span class="sum-value">{{ fmtMs(agg.timeP95Ms) }}</span>
      </div>
      <div class="sum-item">
        <span class="sum-label">扫描</span>
        <span class="sum-value small-value">{{ agg.scannedFiles }} 文件 / {{ fmtNum(agg.scannedLines) }} 行<template v-if="agg.malformedLines > 0"> · <span class="text-amber">{{ fmtNum(agg.malformedLines) }} 行无法解析</span></template></span>
      </div>
      <div class="sum-item">
        <span class="sum-label">耗时</span>
        <span class="sum-value small-value">查询 {{ elapsedMs }} ms<template v-if="summaryElapsedMs"> · 统计 {{ summaryElapsedMs }} ms</template></span>
      </div>
      <div class="spacer"></div>
      <NButton v-if="threatTotal" size="small" type="error" secondary @click="openThreatPanel">⚠ 安全分析（{{ fmtNum(threatTotal) }}）</NButton>
      <NButton size="small" secondary @click="openIpPanel">IP / 爬虫分析</NButton>
      <NButton size="small" secondary @click="goAi">用 AI 分析当前结果 →</NButton>
      <NButton size="small" @click="openExport">导出结果</NButton>
    </div>

    <div v-if="error" class="error-box" style="margin-bottom: 10px">{{ error }}</div>
    <div v-if="warnings.length" class="warn-box" style="margin-bottom: 10px">{{ warnings.join('；') }}</div>

    <!-- 日志表格 -->
    <div class="panel table-panel">
      <div class="table-head">
        <div class="th" style="width: 128px">时间</div>
        <div class="th col-site" style="width: 110px">站点</div>
        <div class="th" style="width: 46px">方法</div>
        <div class="th grow">URL</div>
        <div class="th" style="width: 56px">状态</div>
        <div class="th" style="width: 72px; text-align: right">耗时</div>
        <div class="th" style="width: 112px">客户端 IP</div>
        <div class="th" style="width: 128px">归属地</div>
        <div class="th" style="width: 80px">客户端类型</div>
        <div class="th col-referer" style="width: 180px">来源页 (Referer)</div>
      </div>
      <div ref="viewport" class="table-body" @scroll="onScroll">
        <div v-if="loading" class="empty">正在查询…</div>
        <div v-else-if="rows.length === 0" class="empty">
          <h3>没有匹配的日志</h3>
          <div v-if="agg?.dataMinTime" style="margin-bottom: 6px">
            当前扫描到的日志实际时间范围：<span class="mono">{{ agg.dataMinTime }} ~ {{ agg.dataMaxTime }}</span>
          </div>
          <div v-if="agg && agg.malformedLines > 0" style="margin-bottom: 6px; color: var(--warning)">
            有 {{ fmtNum(agg.malformedLines) }} 行日志格式无法解析，已跳过
          </div>
          <div>尝试调整时间范围、站点或过滤条件</div>
        </div>
        <template v-else>
          <div :style="{ height: rows.length * ROW_HEIGHT + 'px', position: 'relative' }">
            <div :style="{ transform: `translateY(${visibleRows.start * ROW_HEIGHT}px)` }">
              <div
                v-for="(r, idx) in visibleRows.items" :key="visibleRows.start + idx"
                class="tr" :class="{ 'tr-threat': r.isThreat }" :style="{ height: ROW_HEIGHT + 'px' }"
                @click="openDetail(r)"
              >
                <div class="td mono" style="width: 128px">{{ r.timestamp.slice(5) }}</div>
                <div class="td ellipsis col-site" style="width: 110px" :title="r.site">{{ r.site }}</div>
                <div class="td mono" style="width: 46px; font-size: 12px">{{ r.method }}</div>
                <div class="td ellipsis grow mono" :title="r.threatReason || r.url"><span v-if="r.isThreat" class="threat-badge" :class="'sev-' + r.threatSeverity" @click.stop="filterByThreatCategory(r.threatCategory)">{{ r.threatLabel }}</span>{{ r.url }}</div>
                <div class="td" style="width: 56px">
                  <span class="status-badge" :class="statusClass(r.status)">{{ r.status ?? '-' }}<template v-if="r.subStatus">.{{ r.subStatus }}</template></span>
                </div>
                <div class="td mono" style="width: 72px; text-align: right" :class="{ 'text-red': (r.timeTakenMs ?? 0) >= 1000 }">{{ r.timeTakenMs != null ? r.timeTakenMs + 'ms' : '-' }}</div>
                <div class="td mono" style="width: 112px; font-size: 12px">{{ r.clientIp }}</div>
                <div class="td ellipsis" style="width: 128px; font-size: 12px; color: #475467" :title="r.clientLocation || '未知'">{{ r.clientLocation || '未知' }}</div>
                <div class="td" style="width: 80px">
                  <span v-if="r.isBot" class="bot-badge" :class="'bot-' + (r.botCategory || 'other')" :title="r.botName + ' · ' + (r.userAgent || '')">{{ r.botName || r.botLabel }}</span>
                  <span v-else class="bot-badge bot-browser">浏览器</span>
                </div>
                <div class="td ellipsis col-referer mono" style="width: 180px; font-size: 12px; color: #475467" :title="r.referer || '无'">{{ r.referer || '-' }}</div>
              </div>
            </div>
          </div>
          <div v-if="hasMore" class="load-more">
            <NButton size="small" :loading="loadingMore" @click="loadMore">加载更多（当前 {{ rows.length }} 条）</NButton>
          </div>
          <div v-else class="load-more muted small">已加载全部 {{ rows.length }} 条结果</div>
        </template>
      </div>
    </div>

    <!-- 详情抽屉 -->
    <NDrawer v-model:show="detailOpen" :width="560" placement="right">
      <NDrawerContent v-if="detail" title="日志详情" closable>
        <div class="detail-actions">
          <NButton size="small" secondary @click="copyText(JSON.stringify(detail, null, 2))">复制整条</NButton>
          <NButton v-if="detail.uriStem" size="small" @click="filterBy('uri_stem', detail.uriStem)">按此 URL 过滤</NButton>
          <NButton v-if="detail.clientIp" size="small" @click="filterBy('client_ip', detail.clientIp)">按此 IP 过滤</NButton>
          <NButton v-if="detail.status" size="small" @click="filterBy('status', String(detail.status))">按此状态码过滤</NButton>
          <NButton v-if="detail.userAgent" size="small" @click="filterBy('user_agent', detail.userAgent)">按此 UA 过滤</NButton>
          <NButton v-if="detail.referer" size="small" @click="filterBy('referer', detail.referer)">按此 Referer 过滤</NButton>
          <NButton v-if="detail.botCategory" size="small" @click="detailOpen = false; filterByBotCategory(detail.botCategory)">按此客户端类型过滤</NButton>
          <NButton v-if="detail.isThreat" size="small" type="error" @click="detailOpen = false; filterByThreatCategory(detail.threatCategory)">按此威胁类型过滤</NButton>
        </div>
        <div v-if="detail.isThreat" class="threat-detail" :class="'sev-border-' + detail.threatSeverity">
          <div class="threat-title">⚠ 命中非法请求特征：<strong>{{ detail.threatLabel }}</strong>
            <span class="sev-tag" :class="'sev-' + detail.threatSeverity">{{ { high: '高危', medium: '中危', low: '低危' }[detail.threatSeverity || 'low'] }}</span>
          </div>
          <div class="threat-reason">{{ detail.threatReason }}</div>
        </div>
        <div class="kv-grid">
          <div class="k">时间（本地）</div><div class="v mono">{{ detail.timestamp }}</div>
          <div class="k">站点</div><div class="v">{{ detail.site }}</div>
          <div class="k">方法</div><div class="v mono">{{ detail.method }}</div>
          <div class="k">URL</div><div class="v mono" style="word-break: break-all">{{ detail.url }}</div>
          <div class="k">路径</div><div class="v mono">{{ detail.uriStem }}</div>
          <div class="k">查询参数</div><div class="v mono">{{ detail.uriQuery || '-' }}</div>
          <div class="k">状态码</div><div class="v"><span class="status-badge" :class="statusClass(detail.status)">{{ detail.status ?? '-' }}</span> <span v-if="detail.subStatus" class="muted">子状态 {{ detail.subStatus }}</span> <span v-if="detail.win32Status" class="muted">Win32 {{ detail.win32Status }}</span></div>
          <div class="k">耗时</div><div class="v mono" :class="{ 'text-red': (detail.timeTakenMs ?? 0) >= 1000 }">{{ detail.timeTakenMs != null ? detail.timeTakenMs + ' ms' : '-' }}</div>
          <div class="k">发送 / 接收</div><div class="v mono">{{ detail.bytesSent ?? '-' }} / {{ detail.bytesReceived ?? '-' }} bytes</div>
          <div class="k">客户端 IP</div><div class="v mono">{{ detail.clientIp || '-' }}</div>
          <div class="k">IP 归属地</div><div class="v">{{ detail.clientLocation || '未知' }}</div>
          <div class="k">客户端类型</div><div class="v">
            <span class="bot-badge" :class="'bot-' + (detail.botCategory || 'other')">{{ detail.botLabel || '未知' }}</span>
            <span v-if="detail.botName && detail.botName !== detail.botLabel && detail.botName !== '浏览器'" class="muted"> {{ detail.botName }}</span>
          </div>
          <div class="k">服务器 IP:端口</div><div class="v mono">{{ detail.serverIp || '-' }}:{{ detail.port ?? '-' }}</div>
          <div class="k">Host</div><div class="v mono">{{ detail.host || '-' }}</div>
          <div class="k">用户名</div><div class="v mono">{{ detail.username || '-' }}</div>
          <div class="k">协议</div><div class="v mono">{{ detail.protocol || '-' }}</div>
          <div class="k">User-Agent</div><div class="v mono" style="word-break: break-all">{{ detail.userAgent || '-' }}</div>
          <div class="k">Referer</div><div class="v mono" style="word-break: break-all">{{ detail.referer || '-' }}</div>
          <template v-if="detail.extra">
            <template v-for="(v, k) in detail.extra" :key="k">
              <div class="k">{{ k }}</div><div class="v mono" style="word-break: break-all">{{ v }}</div>
            </template>
          </template>
        </div>
      </NDrawerContent>
    </NDrawer>

    <!-- 保存过滤器弹窗 -->
    <NModal v-model:show="saveModal" preset="card" title="保存过滤器" style="width: 420px">
      <NInput v-model:value="saveName" placeholder="过滤器名称，例如：慢请求排查" @keyup.enter="doSaveFilter" />
      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="saveModal = false">取消</NButton>
          <NButton type="primary" @click="doSaveFilter">保存</NButton>
        </div>
      </template>
    </NModal>

    <!-- IP / 爬虫分析弹窗 -->
    <NModal v-model:show="ipPanelOpen" preset="card" title="IP / 爬虫分析" style="width: 980px; max-width: 96vw">
      <div class="row wrap" style="gap: 8px; margin-bottom: 12px">
        <div class="seg">
          <button class="seg-btn" :class="{ active: ipPanelTab === 'ips' }" @click="ipPanelTab = 'ips'">IP 明细（{{ agg?.topIps?.length || 0 }}）</button>
          <button class="seg-btn" :class="{ active: ipPanelTab === 'bots' }" @click="ipPanelTab = 'bots'">爬虫 / 来源汇总（{{ agg?.botStats?.length || 0 }}）</button>
        </div>
        <span class="spacer"></span>
        <NInput v-model:value="ipLookupText" placeholder="输入任意 IP 查归属地，如 114.114.114.114" style="width: 260px" @keyup.enter="lookupIp" />
        <NButton :loading="ipLookupLoading" @click="lookupIp">查询归属地</NButton>
      </div>
      <div v-if="ipLookupResult" class="lookup-result">
        <span class="mono">{{ ipLookupResult.ip }}</span>
        <span class="bot-badge bot-search">{{ ipLookupResult.location || '未找到归属地' }}</span>
        <span v-if="ipLookupResult.isp" class="muted small">ISP：{{ ipLookupResult.isp }}</span>
        <button class="cond-x" @click="ipLookupResult = null">×</button>
      </div>

      <template v-if="ipPanelTab === 'ips'">
        <div class="row wrap" style="gap: 8px; margin-bottom: 10px">
          <NInput v-model:value="ipFilter" placeholder="过滤 IP / 归属地 / 爬虫名称 / UA" clearable style="width: 280px" />
          <NSelect v-model:value="ipCategory" :options="botCategoryOptions" style="width: 150px" />
          <NButton size="small" secondary :loading="verifyingBots" @click="verifyBots">校验爬虫真伪(PTR反查)</NButton>
          <span class="muted small">统计当前查询条件下的 Top 100 IP；点击行可在日志中查看该 IP 的全部请求</span>
        </div>
        <div v-if="!filteredIps.length" class="empty">没有匹配的 IP 数据</div>
        <div v-else class="ip-table-wrap">
          <table class="ip-table">
            <thead>
              <tr>
                <th>IP</th><th>归属地</th><th>类型</th><th>名称</th><th style="text-align:right">请求数</th>
                <th style="text-align:right">错误</th><th>示例 UA</th><th>反查</th><th></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="x in filteredIps" :key="x.ip">
                <td class="mono">{{ x.ip }}</td>
                <td :title="x.location"><div class="ellipsis" style="max-width: 200px">{{ x.location || '未知' }}</div></td>
                <td><span class="bot-badge" :class="'bot-' + (x.botCategory || 'other')">{{ x.botLabel || '其他' }}</span></td>
                <td>{{ x.botName || '-' }}</td>
                <td class="mono" style="text-align:right">{{ fmtNum(x.count) }}</td>
                <td class="mono" style="text-align:right" :class="{ 'text-red': x.errors > 0 }">{{ x.errors ? fmtNum(x.errors) : '-' }}</td>
                <td :title="x.userAgent + ' · 最近访问 ' + x.lastTime"><div class="ellipsis small" style="max-width: 140px">{{ x.userAgent || '-' }}</div></td>
                <td>
                  <span v-if="botVerify[x.ip]" class="ptr-badge" :class="botVerify[x.ip].verified ? 'ptr-ok' : (botVerify[x.ip].spoofed ? 'ptr-bad' : 'ptr-na')" :title="botVerify[x.ip].reason + (botVerify[x.ip].hostname ? ' · ' + botVerify[x.ip].hostname : '')">
                    {{ botVerify[x.ip].verified ? '✓ 真实' : (botVerify[x.ip].spoofed ? '⚠ 疑似伪造' : (botVerify[x.ip].hasPtr ? '未知来源' : '无PTR')) }}
                  </span>
                  <span v-else class="muted small">{{ (x.botCategory === 'search' || x.botCategory === 'ai') ? '—' : '' }}</span>
                </td>
                <td><button class="chip" @click="viewIpLogs(x.ip)">查看日志</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <template v-else>
        <div class="muted small" style="margin-bottom: 10px">
          根据 User-Agent 识别：搜索引擎（含 AI 爬虫）共 {{ fmtNum(searchBotStats.reduce((s, b) => s + b.count, 0)) }} 条请求，
          全部非浏览器请求 {{ fmtNum(agg?.botRequests || 0) }} 条（占 {{ agg?.total ? ((agg.botRequests / agg.total) * 100).toFixed(1) : 0 }}%）。
        </div>
        <div v-if="!agg?.botStats?.length" class="empty">当前结果中没有识别到爬虫/非浏览器请求</div>
        <div v-else class="ip-table-wrap">
          <table class="ip-table">
            <thead>
              <tr><th>类型</th><th>名称</th><th style="text-align:right">请求数</th><th style="text-align:right">独立 IP</th><th style="text-align:right">错误</th><th>示例 UA</th><th></th></tr>
            </thead>
            <tbody>
              <tr v-for="b in agg.botStats" :key="b.category + b.name">
                <td><span class="bot-badge" :class="'bot-' + b.category">{{ b.label }}</span></td>
                <td>{{ b.name }}</td>
                <td class="mono" style="text-align:right">{{ fmtNum(b.count) }}</td>
                <td class="mono" style="text-align:right">{{ fmtNum(b.uniqueIps) }}</td>
                <td class="mono" style="text-align:right" :class="{ 'text-red': b.errors > 0 }">{{ b.errors ? fmtNum(b.errors) : '-' }}</td>
                <td :title="b.sampleUa"><div class="ellipsis small" style="max-width: 300px">{{ b.sampleUa }}</div></td>
                <td><button class="chip" @click="viewBotCategoryLogs(b.category)">查看日志</button></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-if="searchBotStats.length" style="margin-top: 16px">
          <div class="panel-title" style="margin-bottom: 8px">搜索引擎 / AI 爬虫 Top IP</div>
          <div class="ip-table-wrap">
            <table class="ip-table">
              <thead><tr><th>IP</th><th>归属地</th><th>类型</th><th>名称</th><th style="text-align:right">请求数</th><th></th></tr></thead>
              <tbody>
                <tr v-for="x in (agg?.topIps || []).filter(i => i.botCategory === 'search' || i.botCategory === 'ai').slice(0, 20)" :key="x.ip">
                  <td class="mono">{{ x.ip }}</td>
                  <td>{{ x.location || '未知' }}</td>
                  <td><span class="bot-badge" :class="'bot-' + x.botCategory">{{ x.botLabel }}</span></td>
                  <td>{{ x.botName }}</td>
                  <td class="mono" style="text-align:right">{{ fmtNum(x.count) }}</td>
                  <td><button class="chip" @click="viewIpLogs(x.ip)">查看日志</button></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>

      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="ipPanelOpen = false">关闭</NButton>
        </div>
      </template>
    </NModal>

    <!-- 安全分析 / 非法请求弹窗 -->
    <NModal v-model:show="threatPanelOpen" preset="card" title="⚠ 安全分析 · 非法请求" style="width: 920px; max-width: 96vw">
      <div class="threat-summary">
        当前查询条件下共识别到 <strong class="text-red">{{ fmtNum(threatTotal) }}</strong> 条非法 / 攻击请求
        <span class="muted">（占 {{ agg?.total ? ((threatTotal / agg.total) * 100).toFixed(2) : 0 }}%，扫描 {{ fmtNum(agg?.scannedLines || 0) }} 行）</span>
        <span class="spacer"></span>
        <label class="check-label"><input type="checkbox" :checked="scannerCountOn" :disabled="scanning" @change="setScannerCount(($event.target as HTMLInputElement).checked)" /> 扫描探测计入总数</label>
      </div>
      <div v-if="!threatTotal" class="empty">未发现命中攻击特征的请求</div>
      <template v-else>
        <!-- 高危区：返回 2xx 的非法请求（疑似已得手 / 真实暴露） -->
        <div v-if="threatSuccessUrls.length" class="danger-zone">
          <div class="dz-head">🔴 高危 · 返回 2xx 的非法请求（后端已处理 / 文件真实暴露，优先处理）
            <button class="link-btn" :disabled="scanning" @click="setScannerCount(false)">扫描太吵？只留这类 →</button>
          </div>
          <table class="ip-table">
            <thead><tr><th>URL</th><th style="text-align:right">次数</th><th style="text-align:right">状态</th><th>类型</th><th></th></tr></thead>
            <tbody>
              <tr v-for="u in threatSuccessUrls.slice(0, 12)" :key="u.url">
                <td class="mono" style="max-width: 360px"><div class="ellipsis" :title="u.url">{{ u.url }}</div></td>
                <td class="mono" style="text-align:right">{{ fmtNum(u.count) }}</td>
                <td class="mono text-red" style="text-align:right">{{ u.status }}</td>
                <td><span class="threat-badge">{{ u.label }}</span></td>
                <td><button class="chip" @click="viewThreatUrl(u.url)">查看</button></td>
              </tr>
            </tbody>
          </table>
          <div class="dz-tip">若某条是你自己的正常路径被误判，可在 设置 → 非法请求识别 → 忽略路径 加入；若是 <code>.env</code> / <code>.git</code> 返回 200，说明配置/源码已公网可读，请立即在服务器屏蔽并轮换密钥。</div>
        </div>

        <div class="panel-title" style="margin: 14px 0 8px">按返回结果排查（点击即在「非法请求」基础上过滤）</div>
        <div class="row wrap" style="gap: 8px">
          <button
            v-for="s in threatStatusItems" :key="s.key" class="ts-item" :class="'ts-' + s.tone"
            :title="s.hint" @click="viewThreatStatus(s.key)"
          >
            <span class="ts-label">{{ s.label }}</span>
            <span class="ts-count">{{ fmtNum(s.count) }}</span>
            <span class="ts-go">查看 →</span>
          </button>
        </div>

        <div class="grid-2" style="margin-top: 14px">
          <div>
            <div class="panel-title" style="margin-bottom: 8px">攻击类型分布</div>
            <table class="ip-table">
              <thead><tr><th>类型</th><th style="text-align:right">次数</th><th style="text-align:right">占比</th><th></th></tr></thead>
              <tbody>
                <tr v-for="t in threatCategories" :key="t.key">
                  <td><span class="threat-badge sev-tag-inline">{{ { sqli:'SQL 注入', xss:'XSS 跨站', traversal:'目录穿越', cmdinj:'命令注入', webshell:'WebShell/敏感文件', scanner:'漏洞扫描探测', badmethod:'可疑 HTTP 方法', badua:'攻击工具 UA' }[t.key] || t.key }}</span></td>
                  <td class="mono" style="text-align:right">{{ fmtNum(t.count) }}</td>
                  <td class="mono" style="text-align:right">{{ threatTotal ? ((t.count / threatTotal) * 100).toFixed(1) : 0 }}%</td>
                  <td><button class="chip" @click="viewThreatCategory(t.key)">查看</button></td>
                </tr>
              </tbody>
            </table>
          </div>
          <div>
            <div class="panel-title" style="margin-bottom: 8px">攻击来源 IP Top</div>
            <div class="ip-table-wrap" style="max-height: 300px">
              <table class="ip-table">
                <thead><tr><th>IP</th><th>归属地</th><th>主要类型</th><th style="text-align:right">命中</th><th style="text-align:right">总请求</th><th></th></tr></thead>
                <tbody>
                  <tr v-for="x in topThreatIps" :key="x.ip">
                    <td class="mono">{{ x.ip }}</td>
                    <td><div class="ellipsis" style="max-width: 120px" :title="x.location">{{ x.location || '未知' }}</div></td>
                    <td>{{ x.threatLabel || '-' }}</td>
                    <td class="mono text-red" style="text-align:right">{{ fmtNum(x.threatCount) }}</td>
                    <td class="mono" style="text-align:right">{{ fmtNum(x.count) }}</td>
                    <td><button class="chip" @click="viewThreatIp(x.ip)">查看</button></td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
        <div class="muted small" style="margin-top: 12px">提示：识别基于请求特征（URL / 查询串 / 方法 / UA）的规则匹配，可能存在误报或漏报；点击「查看」在日志明细中核对原始请求。</div>
      </template>
      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="threatPanelOpen = false">关闭</NButton>
          <NButton type="error" @click="threatPanelOpen = false; toggleThreat()">只看非法请求明细</NButton>
        </div>
      </template>
    </NModal>

    <!-- 导出弹窗 -->
    <NModal v-model:show="exportOpen" preset="card" title="导出查询结果" style="width: 640px">
      <div v-if="!exportJob">
        <div class="row" style="margin-bottom: 12px">
          <span class="muted">格式</span>
          <div class="seg">
            <button class="seg-btn" :class="{ active: exportFormat === 'csv' }" @click="exportFormat = 'csv'">CSV（Excel 可直接打开）</button>
            <button class="seg-btn" :class="{ active: exportFormat === 'jsonl' }" @click="exportFormat = 'jsonl'">JSONL</button>
          </div>
        </div>
        <div v-if="exportFormat === 'csv'" style="margin-bottom: 12px">
          <div class="muted small" style="margin-bottom: 6px">导出列</div>
          <div class="row wrap" style="gap: 6px">
            <label v-for="c in allColumns" :key="c.value" class="check-chip">
              <input type="checkbox" :value="c.value" v-model="exportColumns" /> {{ c.label }}
            </label>
          </div>
        </div>
        <div class="muted small">
          导出将按当前时间范围、站点和过滤条件执行，默认最多 50 万行，流式写入磁盘，不会占用大量内存。
        </div>
      </div>
      <div v-else class="export-progress">
        <div class="row">
          <span class="muted">状态</span>
          <strong>{{ { queued: '排队中', running: '导出中…', done: '已完成', failed: '失败', canceled: '已取消' }[exportJob.status] }}</strong>
          <span v-if="exportJob.status === 'done'" class="muted">· {{ fmtNum(exportJob.matched) }} 行 · {{ fmtSize(exportJob.fileSize) }}</span>
          <span v-if="exportJob.truncated" class="warn-box" style="padding: 2px 8px">达到行数上限，已截断</span>
        </div>
        <div v-if="exportJob.status === 'running'" class="progress-track"><div class="progress-bar"></div></div>
        <div v-if="exportJob.error" class="error-box" style="margin-top: 8px">{{ exportJob.error }}</div>
        <div v-if="exportJob.status === 'done'" class="row" style="margin-top: 12px">
          <a class="btn-link" :href="api.exportDownloadUrl(exportJob.id)" download>{{ exportJob.fileName }} ↓ 下载</a>
        </div>
        <div v-if="exportJob.status === 'running' || exportJob.status === 'queued'" class="row" style="margin-top: 12px">
          <NButton size="small" @click="cancelExport(exportJob.id)">取消导出</NButton>
        </div>
      </div>

      <div v-if="exportJobs.length" class="export-history">
        <div class="muted small" style="margin-bottom: 6px">最近导出</div>
        <div v-for="j in exportJobs.slice(0, 8)" :key="j.id" class="export-row">
          <span class="mono small">{{ j.fileName }}</span>
          <span class="muted small">{{ { queued: '排队', running: '进行中', done: '完成', failed: '失败', canceled: '取消' }[j.status] }} · {{ fmtNum(j.matched) }} 行</span>
          <a v-if="j.status === 'done'" :href="api.exportDownloadUrl(j.id)" download class="small">下载</a>
          <button v-if="j.status === 'running' || j.status === 'queued'" class="cond-x" @click="cancelExport(j.id)">×</button>
          <button class="cond-x" @click="deleteExport(j.id)">🗑</button>
        </div>
      </div>

      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="exportOpen = false">关闭</NButton>
          <NButton v-if="!exportJob" type="primary" :loading="exporting" @click="startExport">开始导出</NButton>
        </div>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.logs-page { max-width: none; padding-bottom: 16px; }
.filter-panel { padding: 14px 16px; }
.filter-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.divider { width: 1px; height: 18px; background: var(--border); margin: 0 2px; }
.check-label { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: #475467; cursor: pointer; white-space: nowrap; }
.saved-select { height: 28px; border: 1px solid var(--border); border-radius: 8px; padding: 0 8px; font-size: 12.5px; background: #fff; color: var(--text); }
.builder { margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--border); }
.cond-list, .saved-list { margin-top: 10px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.active-filter-bar {
  margin-top: 10px; padding: 8px 10px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  background: #f5f8ff; border: 1px solid #dbe6fb; border-radius: 8px;
}
.active-filter-bar .cond-tag { max-width: 360px; }
.cond-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.reset-chip { border-color: #fecaca; background: #fef2f2; color: #b91c1c; }
.reset-chip:hover { border-color: #f87171; background: #fee2e2; }
.cond-tag {
  display: inline-flex; align-items: center; gap: 6px;
  background: var(--primary-soft); color: #1e40af; border: 1px solid #c7d7fb;
  border-radius: 6px; padding: 3px 8px; font-size: 12px;
}
.cond-x { border: none; background: transparent; cursor: pointer; color: inherit; opacity: .6; font-size: 13px; padding: 0 1px; line-height: 1; }
.cond-x:hover { opacity: 1; }
.seg { display: inline-flex; background: #e8ecf3; border-radius: 8px; padding: 3px; }
.seg-btn { border: none; background: transparent; padding: 6px 12px; border-radius: 6px; font-size: 12.5px; color: #4b5563; cursor: pointer; }
.seg-btn.active { background: #fff; color: var(--text); font-weight: 600; box-shadow: 0 1px 2px rgba(0,0,0,0.08); }
.small-seg .seg-btn { padding: 4px 10px; font-size: 12px; }
.summary-bar {
  display: flex; align-items: center; gap: 22px; flex-wrap: wrap;
  margin-top: 12px; padding: 10px 16px;
  background: #fff; border: 1px solid var(--border); border-radius: var(--radius);
}
.sum-item { display: flex; flex-direction: column; gap: 1px; }
.sum-label { font-size: 11px; color: var(--muted); }
.sum-value { font-size: 16px; font-weight: 700; font-variant-numeric: tabular-nums; }
.small-value { font-size: 12.5px; font-weight: 500; color: #475467; }
.text-red { color: #dc2626; }
.text-amber { color: #d97706; }
.text-purple { color: #7c3aed; }
.chip-bot { border-color: #ddd6fe; background: #faf5ff; color: #6d28d9; }
.chip-bot.active { border-color: #7c3aed; background: #ede9fe; color: #5b21b6; }
.link-btn { border: none; background: transparent; color: var(--primary); font-size: 12.5px; cursor: pointer; padding: 0; white-space: nowrap; }
.link-btn:hover { text-decoration: underline; }
.chip-bot:hover { border-color: #a78bfa; background: #f3e8ff; }
.bot-badge {
  display: inline-block; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  padding: 1px 6px; border-radius: 5px; font-size: 11px; line-height: 17px; font-weight: 500;
  background: #f1f3f7; color: #475467;
}
.bot-search { background: #e8f7ee; color: #15803d; }
.bot-ai { background: #ede9fe; color: #6d28d9; }
.bot-seo { background: #e0f2fe; color: #0369a1; }
.bot-monitor { background: #fef3c7; color: #b45309; }
.bot-script { background: #fdecec; color: #b91c1c; }
.bot-other { background: #f1f3f7; color: #4b5563; }
.bot-browser { background: #f1f3f7; color: #6b7688; }
.ip-table-wrap { max-height: 52vh; overflow: auto; border: 1px solid var(--border); border-radius: 8px; }
.ip-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.ip-table th {
  position: sticky; top: 0; z-index: 1; background: #f8fafc; text-align: left;
  padding: 8px 10px; border-bottom: 1px solid var(--border); color: #475467; font-weight: 600; white-space: nowrap;
}
.ip-table td { padding: 7px 10px; border-bottom: 1px solid #f0f2f6; vertical-align: middle; white-space: nowrap; }
.ip-table td.ellipsis { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ip-table .chip { white-space: nowrap; }
.ip-table tr:last-child td { border-bottom: none; }
.ip-table tbody tr:hover { background: #f5f8ff; }
.lookup-result { display: flex; align-items: center; gap: 10px; background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; margin-bottom: 12px; }
.table-panel { margin-top: 12px; display: flex; flex-direction: column; overflow: hidden; }
.table-head {
  display: flex; align-items: center; padding: 0 26px 0 16px; height: 38px;
  background: #f8fafc; border-bottom: 1px solid var(--border);
  font-size: 12px; font-weight: 600; color: #475467; flex-shrink: 0;
}
.th { padding: 0 8px 0 0; }
.table-body { height: calc(100vh - 300px); min-height: 320px; overflow-y: auto; overflow-x: auto; scrollbar-gutter: stable; }
.tr { display: flex; align-items: center; padding: 0 16px; border-bottom: 1px solid #f0f2f6; cursor: pointer; font-size: 13px; }
.tr:hover { background: #f5f8ff; }
.td { padding: 0 8px 0 0; flex-shrink: 0; }
.grow { flex: 1; min-width: 0; }
.load-more { text-align: center; padding: 12px; }
.detail-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
.check-chip { display: inline-flex; align-items: center; gap: 4px; font-size: 12.5px; border: 1px solid var(--border); border-radius: 6px; padding: 3px 8px; cursor: pointer; }
.export-progress { padding: 4px 0; }
.progress-track { height: 6px; background: #eef1f6; border-radius: 4px; overflow: hidden; margin-top: 10px; }
.progress-bar { height: 100%; width: 35%; background: linear-gradient(90deg, #93c5fd, #2563eb, #93c5fd); background-size: 200% 100%; animation: slide 1.2s linear infinite; border-radius: 4px; }
@keyframes slide { from { background-position: 200% 0; } to { background-position: -200% 0; } }
.btn-link { color: var(--primary); font-weight: 600; }
.export-history { margin-top: 18px; padding-top: 12px; border-top: 1px solid var(--border); }
.export-row { display: flex; align-items: center; gap: 10px; padding: 5px 0; }
.export-row .mono { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.chip-threat { border-color: #fecaca; background: #fef2f2; color: #b91c1c; font-weight: 600; }
.chip-threat.active { border-color: #dc2626; background: #fee2e2; color: #991b1b; }
.chip-threat:hover { border-color: #f87171; background: #fee2e2; }
.tr-threat { background: #fff7f7; }
.tr-threat:hover { background: #feecec; }
.threat-badge {
  display: inline-block; margin-right: 6px; padding: 0 6px; border-radius: 5px;
  font-size: 11px; line-height: 17px; font-weight: 600; vertical-align: middle;
  background: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; cursor: pointer; white-space: nowrap;
}
.threat-badge.sev-medium { background: #fef3c7; color: #b45309; border-color: #fde68a; }
.threat-badge.sev-low { background: #f1f3f7; color: #64748b; border-color: #e2e8f0; }
.sev-tag-inline { cursor: default; }
.clickable { cursor: pointer; text-decoration: underline dotted; text-underline-offset: 3px; }
.threat-summary { font-size: 13.5px; color: var(--text); background: #fef7f7; border: 1px solid #fde0e0; border-radius: 8px; padding: 10px 12px; }
.threat-detail { margin-bottom: 14px; padding: 10px 12px; border-radius: 8px; background: #fef7f7; border-left: 3px solid #dc2626; }
.threat-detail.sev-border-medium { background: #fffbeb; border-left-color: #d97706; }
.threat-detail.sev-border-low { background: #f8fafc; border-left-color: #64748b; }
.threat-title { font-size: 13.5px; color: #b91c1c; margin-bottom: 4px; }
.threat-reason { font-size: 12.5px; color: #475467; word-break: break-all; }
.sev-tag { display: inline-block; margin-left: 8px; padding: 0 8px; border-radius: 999px; font-size: 11px; line-height: 18px; background: #fee2e2; color: #b91c1c; }
.sev-tag.sev-medium { background: #fef3c7; color: #b45309; }
.sev-tag.sev-low { background: #eef2f7; color: #64748b; }
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.danger-zone { border: 1px solid #fecaca; background: #fff5f5; border-radius: 10px; padding: 10px 12px; margin: 4px 0 6px; }
.dz-head { display: flex; align-items: center; gap: 10px; font-size: 13px; font-weight: 700; color: #b91c1c; margin-bottom: 8px; }
.dz-head .link-btn { margin-left: auto; font-weight: 500; }
.danger-zone .ip-table { background: #fff; border-radius: 8px; overflow: hidden; }
.dz-tip { font-size: 11.5px; color: #7c5555; margin-top: 8px; line-height: 1.5; }
.dz-tip code { background: #fde8e8; color: #b91c1c; padding: 0 4px; border-radius: 4px; }
.ptr-badge { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11px; white-space: nowrap; }
.ptr-ok { background: #dcfce7; color: #15803d; }
.ptr-bad { background: #fee2e2; color: #b91c1c; }
.ptr-na { background: #f1f3f7; color: #64748b; }
.ts-item {
  display: inline-flex; align-items: center; gap: 8px; cursor: pointer;
  border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px; background: #fff; font-size: 12.5px;
}
.ts-item:hover { box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
.ts-label { font-weight: 600; }
.ts-count { font-variant-numeric: tabular-nums; font-weight: 700; }
.ts-go { color: var(--muted); font-size: 11.5px; }
.ts-item.ts-danger { border-color: #fecaca; background: #fff7f7; }
.ts-item.ts-danger .ts-count { color: #dc2626; }
.ts-item.ts-warn { border-color: #fde68a; background: #fffdf5; }
.ts-item.ts-warn .ts-count { color: #d97706; }
.ts-item.ts-ok { border-color: #d1fae5; background: #f6fffa; }
.ts-item.ts-ok .ts-count { color: #15803d; }
@media (max-width: 1100px) {
  .col-site { display: none !important; }
}
@media (max-width: 720px) { .grid-2 { grid-template-columns: 1fr; } }
@media (max-width: 1300px) {
  .col-referer { display: none !important; }
}
</style>
