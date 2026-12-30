<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount, computed, watch, nextTick } from 'vue'
import { useRouter } from 'vue-router'
import * as echarts from 'echarts'
import { api, ApiError } from '../api'
import type { AggregateResult } from '../api/types'
import { useQueryStore } from '../stores/query'

const router = useRouter()
const q = useQueryStore()
const loading = ref(false)
const error = ref('')
const agg = ref<AggregateResult | null>(null)
const range = ref<'today' | '7d' | '30d'>('today')
const loadedAt = ref('')
let controller: AbortController | null = null

const timelineRef = ref<HTMLElement | null>(null)
const statusRef = ref<HTMLElement | null>(null)
let timelineChart: echarts.ECharts | null = null
let statusChart: echarts.ECharts | null = null

const rangeLabel = computed(() => ({ today: '今天', '7d': '最近 7 天', '30d': '最近 30 天' }[range.value]))

function buildRange(kind: 'today' | '7d' | '30d') {
  const now = new Date()
  const pad = (n: number) => (n < 10 ? '0' + n : '' + n)
  const fmt = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  // 今天使用固定自然日边界，便于服务端缓存命中
  if (kind === 'today') {
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate())
    const end = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 23, 59, 59)
    return { from: fmt(start), to: fmt(end) }
  }
  const days = kind === '7d' ? 7 : 30
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - days + 1)
  return { from: fmt(start), to: fmt(new Date(now.getTime() + 60_000)) }
}

async function load(force = false) {
  controller?.abort()
  controller = new AbortController()
  loading.value = true
  error.value = ''
  try {
    const { from, to } = buildRange(range.value)
    const res = await api.overview({ from, to, limit: 1 }, controller.signal, force)
    agg.value = res
    loadedAt.value = new Date().toLocaleTimeString('zh-CN', { hour12: false })
    await nextTick()
    renderCharts()
  } catch (e: any) {
    if (e?.name === 'AbortError') return
    error.value = e instanceof ApiError ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
}

function renderCharts() {
  if (!agg.value) return
  if (timelineRef.value && agg.value.timeline.length > 0) {
    timelineChart ??= echarts.init(timelineRef.value)
    const times = agg.value.timeline.map(t => t.time.slice(5))
    timelineChart.setOption({
      tooltip: { trigger: 'axis' },
      legend: { data: ['请求数', '错误数', '非法请求'], top: 0, textStyle: { fontSize: 11 } },
      grid: { left: 44, right: 16, top: 30, bottom: 26 },
      xAxis: { type: 'category', data: times, axisLabel: { fontSize: 11, hideOverlap: true } },
      yAxis: { type: 'value', axisLabel: { fontSize: 11 } },
      series: [
        { name: '请求数', type: 'line', smooth: true, showSymbol: false, data: agg.value.timeline.map(t => t.count), areaStyle: { opacity: 0.08 }, lineStyle: { width: 2, color: '#2563eb' }, itemStyle: { color: '#2563eb' } },
        { name: '错误数', type: 'line', smooth: true, showSymbol: false, data: agg.value.timeline.map(t => t.errors), lineStyle: { width: 1.5, color: '#f59e0b' }, itemStyle: { color: '#f59e0b' } },
        { name: '非法请求', type: 'line', smooth: true, showSymbol: false, data: agg.value.timeline.map(t => t.threat || 0), areaStyle: { opacity: 0.12 }, lineStyle: { width: 2, color: '#dc2626' }, itemStyle: { color: '#dc2626' } },
      ],
    })
  }
  if (statusRef.value && agg.value.statusCounts.length > 0) {
    statusChart ??= echarts.init(statusRef.value)
    const items = agg.value.statusCounts.slice(0, 8)
    statusChart.setOption({
      tooltip: { trigger: 'item' },
      series: [{
        type: 'pie',
        radius: ['45%', '72%'],
        center: ['50%', '50%'],
        label: { formatter: '{b}\n{d}%', fontSize: 11 },
        data: items.map(i => ({ name: i.key, value: i.count })),
        color: ['#22c55e', '#3b82f6', '#6366f1', '#f59e0b', '#f97316', '#ef4444', '#dc2626', '#94a3b8'],
      }],
    })
  }
}

function onResize() {
  timelineChart?.resize()
  statusChart?.resize()
}

function toLogs(preset?: string) {
  q.site = 'all'
  if (preset === '5xx') {
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'status_class', op: 'eq', value: '5xx' })
  } else if (preset === '4xx') {
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'status_class', op: 'eq', value: '4xx' })
  } else if (preset === 'slow') {
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'time_taken', op: 'gt', value: '1000' })
  } else if (preset === 'search') {
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'bot_category', op: 'in', values: ['search', 'ai'] })
  } else if (preset === 'bot') {
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'is_bot', op: 'eq', value: 'true' })
  } else if (preset === 'threat') {
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'is_threat', op: 'eq', value: 'true' })
  } else if (preset === 'threat-cat') {
    // 由 toLogsForThreatCategory 处理，此处兜底
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
    q.clearFilter()
    q.addCondition({ field: 'is_threat', op: 'eq', value: 'true' })
  } else {
    q.clearFilter()
    q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
  }
  router.push('/logs')
}

function fmtNumber(n?: number | null) {
  if (n == null) return '-'
  return n.toLocaleString('zh-CN')
}
function fmtMs(n?: number | null) {
  if (n == null) return '-'
  return n >= 1000 ? (n / 1000).toFixed(2) + ' s' : n + ' ms'
}
function fmtBytes(n?: number | null) {
  if (!n) return '0 B'
  if (n < 1024) return n + ' B'
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB'
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB'
  return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB'
}
const maxHourCount = computed(() => Math.max(1, ...(agg.value?.hourCounts || []).map(h => h.count)))
function hourBarHeight(count: number) {
  return Math.max(2, Math.round((count / maxHourCount.value) * 64)) + 'px'
}
function rangeKindForLogs() {
  return range.value
}
function toLogsForSite(site: string) {
  q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
  q.clearFilter()
  q.site = site
  router.push('/logs')
}
function toLogsForUrl(url: string) {
  q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
  q.clearFilter()
  q.site = 'all'
  q.addCondition({ field: 'uri_stem', op: 'eq', value: url })
  router.push('/logs')
}
const threatCatLabels: Record<string, string> = {
  sqli: 'SQL 注入', xss: 'XSS 跨站', traversal: '目录穿越', cmdinj: '命令注入',
  webshell: 'WebShell/敏感文件', scanner: '漏洞扫描探测', badmethod: '可疑 HTTP 方法', badua: '攻击工具 UA',
}
function threatLabel(k: string) { return threatCatLabels[k] || k }
function toLogsForThreatCategory(cat: string) {
  q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
  q.clearFilter()
  q.site = 'all'
  q.addCondition({ field: 'threat_category', op: 'eq', value: cat })
  router.push('/logs')
}
function toLogsForThreatIp(ip: string) {
  q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
  q.clearFilter()
  q.site = 'all'
  q.addCondition({ field: 'client_ip', op: 'eq', value: ip })
  router.push('/logs')
}
function toLogsForThreatStatus(sc: string) {
  q.setRange(range.value === 'today' ? 'today' : range.value === '7d' ? '7d' : '30d')
  q.clearFilter()
  q.site = 'all'
  q.addCondition({ field: 'is_threat', op: 'eq', value: 'true' })
  q.addCondition({ field: 'status_class', op: 'eq', value: sc })
  router.push('/logs')
}

onMounted(() => {
  window.addEventListener('resize', onResize)
  load()
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize)
  controller?.abort()
  timelineChart?.dispose()
  statusChart?.dispose()
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">总览</h1>
        <div class="page-sub">按时间段汇总所有站点的请求、错误与耗时情况</div>
      </div>
      <div class="row">
        <div class="seg">
          <button v-for="k in (['today', '7d', '30d'] as const)" :key="k" class="seg-btn" :class="{ active: range === k }" @click="range = k; load()">
            {{ { today: '今天', '7d': '近 7 天', '30d': '近 30 天' }[k] }}
          </button>
        </div>
        <span v-if="loadedAt" class="muted small">更新于 {{ loadedAt }}</span>
        <button class="ghost-btn" :disabled="loading" @click="load(true)">刷新</button>
      </div>
    </div>

    <div v-if="error" class="error-box" style="margin-bottom: 14px">{{ error }}</div>

    <div v-if="loading && !agg" class="empty">正在统计…</div>

    <template v-else-if="agg">
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-label">匹配请求总数 <span class="muted">· {{ rangeLabel }}</span></div>
          <div class="stat-value">{{ fmtNumber(agg.total) }}</div>
          <div class="stat-hint">{{ fmtNumber(agg.uniqueIps || 0) }} IP · {{ fmtNumber(agg.uniqueUrls || 0) }} URL · {{ fmtBytes(agg.totalBytesSent) }}</div>
        </div>
        <div class="stat-card" style="cursor: pointer" @click="toLogs('5xx')">
          <div class="stat-label"><span class="dot dot-red"></span>5xx 错误</div>
          <div class="stat-value" style="color: #dc2626">{{ fmtNumber(agg.status5xx) }}</div>
          <div class="stat-hint">{{ agg.total ? ((agg.status5xx / agg.total) * 100).toFixed(2) : 0 }}% · 点击查看 →</div>
        </div>
        <div class="stat-card" style="cursor: pointer" @click="toLogs('4xx')">
          <div class="stat-label"><span class="dot dot-amber"></span>4xx 错误</div>
          <div class="stat-value" style="color: #d97706">{{ fmtNumber(agg.status4xx) }}</div>
          <div class="stat-hint">{{ agg.total ? ((agg.status4xx / agg.total) * 100).toFixed(2) : 0 }}% · 点击查看 →</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">P95 耗时</div>
          <div class="stat-value">{{ fmtMs(agg.timeP95Ms) }}</div>
          <div class="stat-hint">P99 {{ fmtMs(agg.timeP99Ms) }} · 最大 {{ fmtMs(agg.timeMaxMs) }}</div>
        </div>
        <div class="stat-card" style="cursor: pointer" @click="toLogs('bot')">
          <div class="stat-label"><span class="dot dot-purple"></span>爬虫 / 非浏览器请求</div>
          <div class="stat-value" style="color: #7c3aed">{{ fmtNumber(agg.botRequests) }}</div>
          <div class="stat-hint">{{ agg.total ? ((agg.botRequests / agg.total) * 100).toFixed(1) : 0 }}% · 点击查看 →</div>
        </div>
        <div class="stat-card threat-card" style="cursor: pointer" @click="toLogs('threat')">
          <div class="stat-label"><span class="dot dot-red"></span>非法 / 攻击请求</div>
          <div class="stat-value" style="color: #dc2626">{{ fmtNumber(agg.threatCount || 0) }}</div>
          <div class="stat-hint">{{ agg.total ? ((agg.threatCount / agg.total) * 100).toFixed(2) : 0 }}% · 点击查看 →</div>
        </div>
      </div>

      <div v-if="agg.warnings?.length" class="warn-box" style="margin-top: 12px">
        {{ agg.warnings.join('；') }}
      </div>

      <div v-if="agg.threatCount" class="panel security-panel" style="margin-top: 14px">
        <div class="panel-head">
          <span class="panel-title">⚠ 安全分析 · 非法请求</span>
          <button class="chip chip-threat" @click="toLogs('threat')">查看全部非法请求明细 →</button>
        </div>
        <div class="threat-dist">
          <span class="muted small">按结果：</span>
          <button class="dist-btn dist-danger" title="请求被后端正常处理，最可能真正命中，重点排查" @click="toLogsForThreatStatus('2xx')">2xx {{ fmtNumber(agg.threat2xx || 0) }}</button>
          <button class="dist-btn dist-danger" title="payload 进入代码并报错" @click="toLogsForThreatStatus('5xx')">5xx {{ fmtNumber(agg.threat5xx || 0) }}</button>
          <button class="dist-btn dist-warn" title="被重定向，多未真正执行" @click="toLogsForThreatStatus('3xx')">3xx {{ fmtNumber(agg.threat3xx || 0) }}</button>
          <button class="dist-btn dist-ok" title="多为被拦截 / 路径不存在，通常已挡下" @click="toLogsForThreatStatus('4xx')">4xx {{ fmtNumber(agg.threat4xx || 0) }}</button>
        </div>
        <div class="grid-2">
          <div class="list-body" style="padding: 6px 0">
            <div class="security-sub">攻击类型分布</div>
            <div v-for="t in (agg.threatCategories || [])" :key="t.key" class="list-row click-row" @click="toLogsForThreatCategory(t.key)">
              <span class="threat-badge">{{ threatLabel(t.key) }}</span>
              <span class="count text-red grow" style="text-align: left; margin-left: 10px">{{ fmtNumber(t.count) }} 条</span>
              <span class="muted small">{{ ((t.count / agg.threatCount) * 100).toFixed(1) }}%</span>
            </div>
          </div>
          <div class="list-body" style="padding: 6px 0">
            <div class="security-sub">攻击来源 IP Top</div>
            <div v-for="x in (agg.topThreatIps || []).slice(0, 10)" :key="x.ip" class="list-row ip-row click-row" @click="toLogsForThreatIp(x.ip)">
              <span class="mono" style="width: 112px; flex-shrink: 0">{{ x.ip }}</span>
              <span class="ellipsis muted small grow" :title="x.location">{{ x.location || '未知' }}</span>
              <span class="threat-badge">{{ x.threatLabel || threatLabel(x.threatCategory || '') }}</span>
              <span class="count text-red">{{ fmtNumber(x.threatCount) }}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="grid-2" style="margin-top: 14px">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">请求时间线（每分钟）</span>
          </div>
          <div class="chart-wrap">
            <div v-if="agg.timeline.length" ref="timelineRef" class="chart"></div>
            <div v-else class="empty">所选时间段内没有日志</div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">状态码分布</span>
          </div>
          <div class="chart-wrap">
            <div v-if="agg.statusCounts.length" ref="statusRef" class="chart"></div>
            <div v-else class="empty">暂无数据</div>
          </div>
        </div>
      </div>

      <div class="grid-2" style="margin-top: 14px">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">站点请求排行</span>
            <span class="muted small">按请求数 · 共 {{ agg.siteStats?.length || 0 }} 个站点</span>
          </div>
          <div class="table-scroll">
            <table class="mini-table">
              <thead>
                <tr><th>站点</th><th style="text-align:right">请求数</th><th style="text-align:right">4xx / 5xx</th><th style="text-align:right">平均耗时</th><th style="text-align:right">流量</th><th style="text-align:right">独立 IP</th></tr>
              </thead>
              <tbody>
                <tr v-for="s in (agg.siteStats || []).slice(0, 12)" :key="s.site" class="click-row" @click="toLogsForSite(s.site)">
                  <td class="ellipsis" style="max-width: 190px" :title="s.site">{{ s.site }}</td>
                  <td class="mono" style="text-align:right">{{ fmtNumber(s.count) }}</td>
                  <td class="mono" style="text-align:right">
                    <span :class="{ 'text-amber': s.errors4xx > 0 }">{{ s.errors4xx }}</span> /
                    <span :class="{ 'text-red': s.errors5xx > 0 }">{{ s.errors5xx }}</span>
                  </td>
                  <td class="mono" style="text-align:right">{{ fmtMs(s.avgMs) }}</td>
                  <td class="mono" style="text-align:right">{{ fmtBytes(s.bytesSent) }}</td>
                  <td class="mono" style="text-align:right">{{ fmtNumber(s.uniqueIps) }}</td>
                </tr>
              </tbody>
            </table>
            <div v-if="!agg.siteStats?.length" class="empty">暂无数据</div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">慢接口 Top</span>
            <span class="muted small">按慢请求数（&ge;1s）与最大耗时</span>
          </div>
          <div class="table-scroll">
            <table class="mini-table">
              <thead>
                <tr><th>URL</th><th style="text-align:right">请求数</th><th style="text-align:right">平均</th><th style="text-align:right">最大</th><th style="text-align:right">慢请求</th></tr>
              </thead>
              <tbody>
                <tr v-for="u in (agg.slowUrls || []).slice(0, 10)" :key="u.url" class="click-row" @click="toLogsForUrl(u.url)">
                  <td class="ellipsis mono" style="max-width: 200px" :title="u.url">{{ u.url }}</td>
                  <td class="mono" style="text-align:right">{{ fmtNumber(u.count) }}</td>
                  <td class="mono" style="text-align:right" :class="{ 'text-amber': u.avgMs >= 1000 }">{{ fmtMs(u.avgMs) }}</td>
                  <td class="mono" style="text-align:right" :class="{ 'text-red': u.maxMs >= 3000 }">{{ fmtMs(u.maxMs) }}</td>
                  <td class="mono" style="text-align:right" :class="{ 'text-red': u.slowCount > 0 }">{{ fmtNumber(u.slowCount) }}</td>
                </tr>
              </tbody>
            </table>
            <div v-if="!agg.slowUrls?.length" class="empty">暂无数据</div>
          </div>
        </div>
      </div>

      <div class="grid-3" style="margin-top: 14px">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">错误接口 Top</span>
            <span class="muted small">4xx + 5xx</span>
          </div>
          <div class="list-body">
            <div v-if="!agg.errorUrls?.length" class="empty">暂无错误</div>
            <div v-for="u in (agg.errorUrls || []).slice(0, 10)" :key="u.url" class="list-row click-row" @click="toLogsForUrl(u.url)">
              <span class="mono ellipsis grow" :title="u.url">{{ u.url }}</span>
              <span class="count text-red">{{ fmtNumber(u.errors) }}</span>
              <span class="muted small" style="width: 46px; text-align: right">{{ u.count ? ((u.errors / u.count) * 100).toFixed(0) : 0 }}%</span>
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">404 最多的 IP</span>
            <span class="muted small">扫描 / 死链排查</span>
          </div>
          <div class="list-body">
            <div v-if="!agg.notFoundIps?.length" class="empty">暂无 404</div>
            <div v-for="x in (agg.notFoundIps || []).slice(0, 10)" :key="x.ip" class="list-row ip-row">
              <span class="mono" style="width: 112px; flex-shrink: 0">{{ x.ip }}</span>
              <span class="ellipsis muted small grow" :title="x.location">{{ x.location || '未知' }}</span>
              <span class="bot-badge" :class="'bot-' + (x.botCategory || 'other')">{{ x.botName || x.botLabel }}</span>
              <span class="count text-amber">{{ fmtNumber(x.count) }}</span>
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">请求时段分布</span>
            <span class="muted small">按小时</span>
          </div>
          <div class="hour-chart">
            <div v-for="h in (agg.hourCounts || [])" :key="h.hour" class="hour-col" :title="`${h.hour}:00 - ${h.hour}:59  请求 ${h.count}，错误 ${h.errors}`">
              <div class="hour-bar" :style="{ height: hourBarHeight(h.count) }"></div>
              <div class="hour-label">{{ h.hour % 2 === 0 ? h.hour : '' }}</div>
            </div>
          </div>
          <div class="panel-pad row wrap" style="border-top: 1px solid var(--border); padding-top: 10px; padding-bottom: 10px">
            <span class="muted small">方法：</span>
            <span v-for="m in (agg.methodCounts || []).slice(0, 6)" :key="m.key" class="method-chip">{{ m.key }} {{ fmtNumber(m.count) }}</span>
          </div>
        </div>
      </div>

      <div class="grid-3" style="margin-top: 14px">
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Top URL</span>
            <span class="muted small">按访问次数</span>
          </div>
          <div class="list-body">
            <div v-if="!agg.topUrls.length" class="empty">暂无数据</div>
            <div v-for="item in agg.topUrls.slice(0, 10)" :key="item.key" class="list-row">
              <span class="mono ellipsis grow" :title="item.key">{{ item.key }}</span>
              <span class="count">{{ fmtNumber(item.count) }}</span>
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Top 客户端 IP</span>
            <span class="muted small">含归属地与类型</span>
          </div>
          <div class="list-body">
            <div v-if="!agg.topIps?.length" class="empty">暂无数据</div>
            <div v-for="item in agg.topIps.slice(0, 10)" :key="item.ip" class="list-row ip-row">
              <span class="mono" style="width: 112px; flex-shrink: 0">{{ item.ip }}</span>
              <span class="ellipsis muted small grow" :title="item.location">{{ item.location || '未知' }}</span>
              <span class="bot-badge" :class="'bot-' + (item.botCategory || 'other')" :title="item.botName">{{ item.botName || item.botLabel }}</span>
              <span class="count">{{ fmtNumber(item.count) }}</span>
            </div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head">
            <span class="panel-title">Top User-Agent</span>
            <span class="muted small">按请求数</span>
          </div>
          <div class="list-body">
            <div v-if="!agg.topUserAgents.length" class="empty">暂无数据</div>
            <div v-for="item in agg.topUserAgents.slice(0, 10)" :key="item.key" class="list-row">
              <span class="ellipsis grow" :title="item.key">{{ item.key }}</span>
              <span class="count">{{ fmtNumber(item.count) }}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="panel" style="margin-top: 14px">
        <div class="panel-head">
          <span class="panel-title">快速入口</span>
        </div>
        <div class="panel-pad row wrap">
          <button class="chip" @click="toLogs()">查看全部日志</button>
          <button class="chip" @click="toLogs('5xx')">5xx 错误诊断</button>
          <button class="chip" @click="toLogs('4xx')">4xx 请求</button>
          <button class="chip" @click="toLogs('slow')">慢请求（&gt; 1000ms）</button>
          <button class="chip chip-bot" @click="toLogs('search')">搜索引擎 / AI 爬虫</button>
          <button class="chip chip-bot" @click="toLogs('bot')">非浏览器请求</button>
          <button class="chip chip-threat" @click="toLogs('threat')">⚠ 非法 / 攻击请求</button>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.seg { display: inline-flex; background: #e8ecf3; border-radius: 8px; padding: 3px; }
.seg-btn {
  border: none; background: transparent; padding: 6px 12px; border-radius: 6px;
  font-size: 12.5px; color: #4b5563; cursor: pointer;
}
.seg-btn.active { background: #fff; color: var(--text); font-weight: 600; box-shadow: 0 1px 2px rgba(0,0,0,0.08); }
.ghost-btn {
  height: 32px; padding: 0 14px; border-radius: 8px; border: 1px solid var(--border);
  background: #fff; cursor: pointer; font-size: 13px;
}
.ghost-btn:hover { border-color: #b9c6e6; }
.ghost-btn:disabled { opacity: .6; cursor: default; }
.dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; }
.dot-red { background: #dc2626; }
.dot-amber { background: #f59e0b; }
.dot-purple { background: #7c3aed; }
.ip-row { gap: 8px; }
.bot-badge {
  display: inline-block; max-width: 90px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  padding: 1px 6px; border-radius: 5px; font-size: 11px; line-height: 17px; font-weight: 500; flex-shrink: 0;
  background: #f1f3f7; color: #475467;
}
.bot-search { background: #e8f7ee; color: #15803d; }
.bot-ai { background: #ede9fe; color: #6d28d9; }
.bot-seo { background: #e0f2fe; color: #0369a1; }
.bot-monitor { background: #fef3c7; color: #b45309; }
.bot-script { background: #fdecec; color: #b91c1c; }
.bot-other { background: #f1f3f7; color: #4b5563; }
.bot-browser { background: #f1f3f7; color: #6b7688; }
.chip-bot { border-color: #ddd6fe; background: #faf5ff; color: #6d28d9; }
.table-scroll { max-height: 330px; overflow-y: auto; }
.mini-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.mini-table th {
  position: sticky; top: 0; z-index: 1; background: #f8fafc; text-align: left;
  padding: 7px 10px; border-bottom: 1px solid var(--border); color: #475467; font-weight: 600; white-space: nowrap;
}
.mini-table td { padding: 6px 10px; border-bottom: 1px solid #f0f2f6; white-space: nowrap; }
.mini-table tr:last-child td { border-bottom: none; }
.click-row { cursor: pointer; }
.click-row:hover { background: #f5f8ff; }
.hour-chart {
  display: flex; align-items: flex-end; gap: 3px; height: 118px;
  padding: 18px 14px 4px;
}
.hour-col { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-end; height: 100%; }
.hour-bar { width: 100%; max-width: 16px; background: linear-gradient(180deg, #60a5fa, #2563eb); border-radius: 2px 2px 0 0; min-height: 2px; transition: height .2s; }
.hour-col:hover .hour-bar { background: #1d4ed8; }
.hour-label { font-size: 10px; color: var(--muted); margin-top: 3px; }
.method-chip { font-size: 11.5px; background: #f1f4f9; border-radius: 5px; padding: 2px 7px; color: #475467; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.grid-2 { display: grid; grid-template-columns: minmax(0, 1.5fr) minmax(0, 1fr); gap: 14px; }
.grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
.chart-wrap { padding: 8px 8px 4px; min-height: 240px; display: flex; align-items: center; justify-content: center; }
.chart { width: 100%; height: 240px; }
.list-body { padding: 6px 0; max-height: 330px; overflow-y: auto; }
.list-row {
  display: flex; align-items: center; gap: 10px;
  padding: 7px 16px; font-size: 13px;
}
.list-row:hover { background: #f7f9fc; }
.count { color: var(--muted); font-variant-numeric: tabular-nums; font-size: 12.5px; }
.threat-badge {
  display: inline-block; max-width: 160px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  padding: 1px 8px; border-radius: 5px; font-size: 11.5px; line-height: 18px; font-weight: 600; flex-shrink: 0;
  background: #fee2e2; color: #b91c1c; border: 1px solid #fecaca;
}
.chip-threat { border-color: #fecaca; background: #fef2f2; color: #b91c1c; font-weight: 600; }
.chip-threat:hover { border-color: #f87171; background: #fee2e2; }
.security-panel { border-color: #fde0e0; box-shadow: 0 1px 3px rgba(220, 38, 38, 0.06); }
.security-panel .panel-head { background: #fef7f7; }
.threat-card { border-color: #fde0e0; }
.security-sub { font-size: 12px; color: var(--muted); font-weight: 600; padding: 4px 16px 8px; }
.threat-dist { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; padding: 10px 16px; border-bottom: 1px solid var(--border); background: #fffafa; }
.dist-btn { border: 1px solid var(--border); border-radius: 7px; background: #fff; padding: 3px 10px; font-size: 12.5px; cursor: pointer; font-variant-numeric: tabular-nums; }
.dist-btn:hover { box-shadow: 0 1px 3px rgba(0,0,0,0.08); }
.dist-danger { border-color: #fecaca; color: #b91c1c; }
.dist-warn { border-color: #fde68a; color: #b45309; }
.dist-ok { border-color: #d1fae5; color: #15803d; }
@media (max-width: 1100px) {
  .grid-2, .grid-3 { grid-template-columns: 1fr; }
}
</style>
