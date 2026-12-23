<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount, nextTick, watch } from 'vue'
import { useRouter } from 'vue-router'
import { marked } from 'marked'
import DOMPurify from 'dompurify'
import { NButton, NInput, NModal, useMessage } from 'naive-ui'
import { api, aiAnalyzeStream, ApiError } from '../api'
import type { AiOptions, AiPreview, FilterGroup } from '../api/types'
import { useQueryStore } from '../stores/query'

const q = useQueryStore()
const router = useRouter()
const message = useMessage()

const options = ref<AiOptions | null>(null)
const question = ref('')
const mask = ref(true)
const analyzing = ref(false)
const answer = ref('')
const usage = ref<{ promptTokens?: number; completionTokens?: number } | null>(null)
const elapsed = ref(0)
const error = ref('')
const hasResult = ref(false)
let controller: AbortController | null = null
let timer: number | null = null

const previewOpen = ref(false)
const preview = ref<AiPreview | null>(null)
const previewLoading = ref(false)
const previewError = ref('')

const rendered = computed(() => {
  if (!answer.value) return ''
  const html = marked.parse(answer.value, { async: false }) as string
  return DOMPurify.sanitize(html)
})

const templates = [
  { label: '整体分析', text: '请分析当前日志的整体情况：请求量、错误分布、耗时特征，并指出最值得关注的问题和排查方向。' },
  { label: '5xx 错误诊断', text: '请分析当前结果中的 5xx 错误：按状态码/URL/IP 归纳模式，判断可能的原因（应用异常、连接超时、依赖故障等），并给出排查步骤。', preset: '5xx' },
  { label: '慢请求分析', text: '请分析当前结果中的慢请求：哪些 URL 最慢、慢请求集中在什么时间、可能与什么接口或资源相关，给出优化建议。', preset: 'slow' },
  { label: '异常时间段定位', text: '请根据统计和抽样日志定位请求量或错误率异常的时间段，分析该时间段内集中出现的 URL、状态码和客户端，判断是否存在攻击、爬虫或故障。' },
  { label: '生成过滤条件', text: '', action: 'filter' as const },
]

const currentScope = computed(() => {
  const parts: string[] = []
  parts.push(q.site === 'all' ? '全部站点' : `站点 ${q.site}`)
  if (q.from || q.to) parts.push(`${q.from || '不限'} ~ ${q.to || '不限'}`)
  if (q.search) parts.push(`搜索「${q.search}」`)
  if (q.filter.conditions.length) parts.push(`${q.filter.conditions.length} 个条件`)
  return parts.join(' · ')
})

function applyPreset(preset?: string) {
  if (!preset) return
  if (!q.from && !q.to) q.setRange('7d')
  q.clearFilter()
  if (preset === '5xx') q.filter.conditions.push({ field: 'status_class', op: 'eq', value: '5xx' })
  if (preset === 'slow') q.filter.conditions.push({ field: 'time_taken', op: 'gt', value: '1000' })
}

async function openPreview() {
  error.value = ''
  if (!question.value.trim()) { message.warning('请先输入问题或选择分析模板'); return }
  previewOpen.value = true
  previewLoading.value = true
  preview.value = null
  previewError.value = ''
  try {
    preview.value = await api.aiPreview(q.buildQuery({ limit: 1, cursor: undefined }), question.value, mask.value)
  } catch (e: any) {
    previewError.value = e instanceof ApiError ? e.message : '预览构建失败'
  } finally {
    previewLoading.value = false
  }
}

async function confirmAnalyze() {
  previewOpen.value = false
  await analyze()
}

async function analyze() {
  if (!question.value.trim()) { message.warning('请先输入问题'); return }
  controller?.abort()
  controller = new AbortController()
  analyzing.value = true
  answer.value = ''
  usage.value = null
  elapsed.value = 0
  error.value = ''
  hasResult.value = false
  const start = Date.now()
  timer = window.setInterval(() => { elapsed.value = Date.now() - start }, 200)
  // 首屏占用问题：先滚动到答案区
  await nextTick()
  try {
    await aiAnalyzeStream(
      q.buildQuery({ limit: 1, cursor: undefined }),
      question.value,
      mask.value,
      (chunk) => {
        hasResult.value = true
        answer.value += chunk
        scrollToBottom()
      },
      (u) => { usage.value = u },
      controller.signal,
    )
    hasResult.value = true
    q.lastAnswer = answer.value
  } catch (e: any) {
    if (e?.name === 'AbortError') return
    error.value = e instanceof ApiError ? e.message : (e?.message || 'AI 分析失败')
  } finally {
    analyzing.value = false
    if (timer) { clearInterval(timer); timer = null }
    elapsed.value = Date.now() - start
  }
}

function stopAnalyze() {
  controller?.abort()
  analyzing.value = false
}

const answerEl = ref<HTMLElement | null>(null)
function scrollToBottom() {
  nextTick(() => {
    if (answerEl.value) answerEl.value.scrollTop = answerEl.value.scrollHeight
  })
}

// 生成过滤条件
const filterModalOpen = ref(false)
const filterQuestion = ref('')
const filterText = ref('')
const filterGenerating = ref(false)
const parsedFilter = computed<FilterGroup | null>(() => {
  if (!filterText.value) return null
  try {
    let t = filterText.value.trim()
    const m = t.match(/```(?:json)?\s*([\s\S]*?)```/)
    if (m) t = m[1].trim()
    const obj = JSON.parse(t)
    if (!obj || !Array.isArray(obj.conditions)) return null
    return { logic: obj.logic === 'or' ? 'or' : 'and', conditions: obj.conditions, groups: obj.groups || [] }
  } catch { return null }
})

async function generateFilter() {
  if (!filterQuestion.value.trim()) { message.warning('请描述你想筛选的日志'); return }
  filterGenerating.value = true
  filterText.value = ''
  try {
    const res = await api.aiFilter(filterQuestion.value)
    filterText.value = res.text
  } catch (e: any) {
    message.error(e instanceof ApiError ? e.message : '生成失败')
  } finally {
    filterGenerating.value = false
  }
}

function applyGeneratedFilter() {
  if (!parsedFilter.value) { message.error('生成的过滤条件无法解析'); return }
  q.applyFilterGroup(parsedFilter.value)
  filterModalOpen.value = false
  message.success('已应用过滤条件，正在跳转到日志查询')
  router.push('/logs')
}

// 模板点击
function onTemplate(t: typeof templates[number]) {
  if (t.action === 'filter') {
    filterQuestion.value = ''
    filterText.value = ''
    filterModalOpen.value = true
    return
  }
  applyPreset(t.preset)
  question.value = t.text
}

onMounted(async () => {
  try { options.value = await api.aiOptions() } catch { /* ignore */ }
})
onBeforeUnmount(() => {
  controller?.abort()
  if (timer) clearInterval(timer)
})
</script>

<template>
  <div class="page ai-page">
    <div class="page-head">
      <div>
        <h1 class="page-title">AI 日志分析</h1>
        <div class="page-sub">基于当前查询条件的统计摘要和抽样日志，由 AI 给出结论与排查建议</div>
      </div>
      <div class="row">
        <button class="chip" @click="router.push('/logs')">← 返回日志查询</button>
      </div>
    </div>

    <div v-if="options && !options.hasApiKey" class="warn-box" style="margin-bottom: 12px">
      尚未配置 AI API Key。请前往
      <a href="javascript:;" @click="router.push('/settings')">设置页</a>
      填写 OpenAI 兼容接口的 Base URL、API Key 和模型名称，或配置环境变量。
    </div>

    <div class="ai-layout">
      <!-- 左侧：范围、模板、问题 -->
      <div class="panel ai-side">
        <div class="panel-head"><span class="panel-title">分析范围</span></div>
        <div class="panel-pad">
          <div class="scope-box">
            <div class="scope-line"><span class="muted small">站点</span><strong>{{ q.site === 'all' ? '全部站点' : q.site }}</strong></div>
            <div class="scope-line"><span class="muted small">时间</span><strong class="small">{{ q.from || '不限' }} ~ {{ q.to || '不限' }}</strong></div>
            <div class="scope-line"><span class="muted small">条件</span><strong class="small">{{ q.filter.conditions.length ? q.filter.conditions.map(c => `${c.field} ${c.op} ${c.values?.join(',') ?? c.value ?? ''}`).join('；') : '无' }}</strong></div>
            <NButton size="small" quaternary @click="router.push('/logs')">修改范围</NButton>
          </div>

          <div class="side-title">分析模板</div>
          <div class="template-list">
            <button v-for="t in templates" :key="t.label" class="template-btn" @click="onTemplate(t)">{{ t.label }}</button>
          </div>

          <div class="side-title">你的问题</div>
          <NInput v-model:value="question" type="textarea" :autosize="{ minRows: 4, maxRows: 10 }" placeholder="例如：为什么今天下午 3 点后 502 错误明显增多？" />
          <label class="check-label" style="margin-top: 10px">
            <input type="checkbox" v-model="mask" /> 脱敏发送（IP 末段、用户名、URL 敏感参数）
          </label>
          <div class="row" style="margin-top: 12px">
            <NButton type="primary" :loading="analyzing" :disabled="!options?.hasApiKey" @click="openPreview" style="flex: 1">
              {{ analyzing ? '分析中…' : '预览并分析' }}
            </NButton>
            <NButton v-if="analyzing" @click="stopAnalyze">停止</NButton>
          </div>
          <div class="muted small" style="margin-top: 8px; line-height: 1.6">
            不会发送全量日志：只发送聚合统计与抽样日志（默认 {{ options?.sampleRows ?? 80 }} 条），发送前可预览。
          </div>
        </div>
      </div>

      <!-- 右侧：回答 -->
      <div class="panel ai-main">
        <div class="panel-head">
          <span class="panel-title">分析结果</span>
          <span v-if="options" class="muted small">{{ options.model }} · {{ options.baseUrl }}</span>
        </div>
        <div ref="answerEl" class="answer-body">
          <div v-if="!answer && !analyzing && !error" class="empty">
            <h3>等待提问</h3>
            <div>在左侧选择模板或输入问题，点击「预览并分析」开始。发送前会展示将要发给模型的内容。</div>
          </div>
          <div v-if="error" class="error-box" style="margin-bottom: 12px">{{ error }}</div>
          <div v-if="answer || analyzing" class="ai-answer" :class="{ 'cursor-blink': analyzing }" v-html="rendered"></div>
        </div>
        <div v-if="answer || analyzing" class="answer-foot">
          <span class="muted small">耗时 {{ (elapsed / 1000).toFixed(1) }}s</span>
          <span v-if="usage?.promptTokens || usage?.completionTokens" class="muted small">
            · Token：输入 {{ usage?.promptTokens ?? '-' }} / 输出 {{ usage?.completionTokens ?? '-' }}
          </span>
        </div>
      </div>
    </div>

    <!-- 发送内容预览 -->
    <NModal v-model:show="previewOpen" preset="card" title="发送给模型的内容预览" style="width: 860px; max-width: 94vw">
      <div v-if="previewLoading" class="empty">正在生成统计摘要和抽样日志…</div>
      <div v-else-if="previewError" class="error-box">{{ previewError }}</div>
      <template v-else-if="preview">
        <div class="row wrap" style="margin-bottom: 10px">
          <span class="chip active">匹配日志 {{ preview.totalMatched.toLocaleString('zh-CN') }} 条</span>
          <span class="chip">抽样 {{ preview.sampleCount }} 条</span>
          <span class="chip">约 {{ preview.approxTokens.toLocaleString('zh-CN') }} tokens · {{ preview.approxChars.toLocaleString('zh-CN') }} 字符</span>
        </div>
        <div v-if="preview.warnings?.length" class="warn-box" style="margin-bottom: 10px">{{ preview.warnings.join('；') }}</div>
        <div class="preview-block">
          <div class="preview-label">System Prompt</div>
          <pre class="preview-pre">{{ preview.systemPrompt }}</pre>
        </div>
        <div class="preview-block">
          <div class="preview-label">User Prompt（含统计摘要与抽样日志）</div>
          <pre class="preview-pre">{{ preview.userPrompt }}</pre>
        </div>
      </template>
      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="previewOpen = false">取消</NButton>
          <NButton type="primary" :disabled="!preview" @click="confirmAnalyze">确认发送并分析</NButton>
        </div>
      </template>
    </NModal>

    <!-- 生成过滤条件 -->
    <NModal v-model:show="filterModalOpen" preset="card" title="用自然语言生成过滤条件" style="width: 640px; max-width: 94vw">
      <div class="muted small" style="margin-bottom: 8px">描述你想筛选的日志，例如「状态码 5xx 且耗时超过 2 秒的 POST 请求」。</div>
      <div class="row">
        <NInput v-model:value="filterQuestion" placeholder="用一句话描述过滤条件" @keyup.enter="generateFilter" />
        <NButton type="primary" :loading="filterGenerating" @click="generateFilter">生成</NButton>
      </div>
      <div v-if="filterText" style="margin-top: 14px">
        <div class="preview-label">模型输出</div>
        <pre class="preview-pre" style="max-height: 220px">{{ filterText }}</pre>
        <div v-if="parsedFilter" class="row wrap" style="margin-top: 10px">
          <span v-for="(c, i) in parsedFilter.conditions" :key="i" class="cond-tag">{{ c.field }} {{ c.op }} {{ c.values?.join(',') ?? c.value ?? '' }}</span>
        </div>
        <div v-else class="error-box" style="margin-top: 10px">输出不是有效的过滤条件 JSON，可重试生成。</div>
      </div>
      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="filterModalOpen = false">取消</NButton>
          <NButton type="primary" :disabled="!parsedFilter" @click="applyGeneratedFilter">应用到日志查询</NButton>
        </div>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.ai-layout { display: grid; grid-template-columns: 360px 1fr; gap: 14px; align-items: start; }
.ai-side, .ai-main { min-height: 560px; }
.scope-box { background: #f8fafc; border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
.scope-line { display: flex; align-items: baseline; gap: 8px; }
.scope-line .muted { width: 34px; flex-shrink: 0; }
.side-title { font-size: 12.5px; font-weight: 600; color: #475467; margin: 16px 0 8px; }
.template-list { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.template-btn {
  text-align: left; padding: 9px 10px; border: 1px solid var(--border); border-radius: 8px;
  background: #fff; cursor: pointer; font-size: 12.5px; color: var(--text); transition: all .15s;
}
.template-btn:hover { border-color: #b9c6e6; background: var(--primary-soft); color: var(--primary); }
.check-label { display: flex; align-items: center; gap: 6px; font-size: 12.5px; color: #475467; cursor: pointer; }
.answer-body { padding: 18px 20px; height: calc(100vh - 280px); min-height: 420px; overflow-y: auto; }
.answer-foot { padding: 8px 20px; border-top: 1px solid var(--border); display: flex; gap: 8px; }
.preview-block { margin-top: 10px; }
.preview-label { font-size: 12px; font-weight: 600; color: #475467; margin-bottom: 5px; }
.preview-pre {
  background: #f8fafc; border: 1px solid var(--border); border-radius: 8px;
  padding: 10px 12px; margin: 0; max-height: 230px; overflow: auto;
  font-size: 12px; line-height: 1.55; white-space: pre-wrap; word-break: break-all;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.cond-tag { display: inline-flex; background: var(--primary-soft); color: #1e40af; border: 1px solid #c7d7fb; border-radius: 6px; padding: 3px 8px; font-size: 12px; }
@media (max-width: 1000px) {
  .ai-layout { grid-template-columns: 1fr; }
  .answer-body { height: auto; min-height: 320px; }
}
</style>
