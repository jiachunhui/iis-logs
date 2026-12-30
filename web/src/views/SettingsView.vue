<script setup lang="ts">
import { ref, reactive, onMounted, computed } from 'vue'
import { NButton, NInput, NInputNumber, NModal, NSwitch, useMessage, useDialog } from 'naive-ui'
import { api, ApiError } from '../api'
import { useAuthStore } from '../stores/auth'
import type { SettingsDto } from '../api/types'

const auth = useAuthStore()
const message = useMessage()
const dialog = useDialog()

const loading = ref(true)
const saving = ref(false)
const settings = ref<SettingsDto | null>(null)

const form = reactive({
  listen: '',
  tlsCert: '',
  tlsKey: '',
  sessionIdleMinutes: 480,
  timeZone: 'Local',
  iisConfigPath: '',
  logDirsText: '',
  exportMaxRows: 500000,
  aiBaseUrl: '',
  aiModel: '',
  aiKey: '',
  hasApiKey: false,
  apiKeySource: 'none' as string,
  clearAiKey: false,
  aiTimeout: 120,
  aiMaxTokens: 2048,
  aiSampleRows: 80,
  scanConcurrency: 4,
  queryTimeout: 120,
  maxLineLength: 65536,
  fileCacheSeconds: 30,
  maxScanFiles: 400,
  geoEnable: true,
  geoXdbPath: '',
  threatEnable: true,
  threatCountScanner: true,
  threatIgnorePathsText: '',
  threatIgnoreIpsText: '',
  threatIgnoreSitesText: '',
})

const aiTesting = ref(false)
const aiTestResult = ref<{ ok: boolean; message: string; elapsedMs: number } | null>(null)
const pwdModal = ref(false)
const pwdOld = ref('')
const pwdNew = ref('')
const pwdNew2 = ref('')
const pwdUsername = ref('')
const pwdSaving = ref(false)

const isRemoteListen = computed(() => {
  const l = form.listen.trim()
  return l && !/^(127\.|localhost|\[::1\])/i.test(l)
})

function fillForm(s: SettingsDto) {
  form.listen = s.server.listen
  form.tlsCert = s.server.tlsCert
  form.tlsKey = s.server.tlsKey
  form.sessionIdleMinutes = s.server.sessionIdleMinutes
  form.timeZone = s.timeZone || 'Local'
  form.iisConfigPath = s.iisConfigPath || ''
  form.logDirsText = (s.logDirs || []).join('\n')
  form.exportMaxRows = s.export.maxRows
  form.aiBaseUrl = s.ai.baseUrl
  form.aiModel = s.ai.model
  form.hasApiKey = s.ai.hasApiKey
  form.apiKeySource = s.ai.apiKeySource
  form.aiKey = ''
  form.clearAiKey = false
  form.aiTimeout = s.ai.timeoutSeconds
  form.aiMaxTokens = s.ai.maxTokens
  form.aiSampleRows = s.ai.sampleRows
  form.scanConcurrency = s.query.scanConcurrency
  form.queryTimeout = s.query.timeoutSeconds
  form.maxLineLength = s.query.maxLineLength
  form.fileCacheSeconds = s.query.fileCacheSeconds
  form.maxScanFiles = s.query.maxScanFiles
  form.geoEnable = s.geo?.enable ?? true
  form.geoXdbPath = s.geo?.xdbPath || ''
  form.threatEnable = s.threat?.enable ?? true
  form.threatCountScanner = s.threat?.countScanner ?? true
  form.threatIgnorePathsText = (s.threat?.ignorePaths || []).join('\n')
  form.threatIgnoreIpsText = (s.threat?.ignoreIps || []).join('\n')
  form.threatIgnoreSitesText = (s.threat?.ignoreSites || []).join('\n')
}

async function load() {
  loading.value = true
  try {
    const s = await api.settings()
    settings.value = s
    fillForm(s)
  } catch (e: any) {
    message.error(e instanceof ApiError ? e.message : '加载设置失败')
  } finally {
    loading.value = false
  }
}

async function save() {
  if (isRemoteListen.value && !form.tlsCert.trim()) {
    message.error('远程访问必须启用 HTTPS：请填写 TLS 证书路径，或把监听地址改回 127.0.0.1')
    return
  }
  saving.value = true
  try {
    const body: any = {
      server: {
        listen: form.listen.trim(),
        tlsCert: form.tlsCert.trim(),
        tlsKey: form.tlsKey.trim(),
        sessionIdleMinutes: form.sessionIdleMinutes,
      },
      logDirs: form.logDirsText.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
      iisConfigPath: form.iisConfigPath.trim(),
      timeZone: form.timeZone.trim() || 'Local',
      export: { maxRows: form.exportMaxRows },
      ai: {
        baseUrl: form.aiBaseUrl.trim(),
        model: form.aiModel.trim(),
        timeoutSeconds: form.aiTimeout,
        maxTokens: form.aiMaxTokens,
        sampleRows: form.aiSampleRows,
      },
      query: {
        scanConcurrency: form.scanConcurrency,
        timeoutSeconds: form.queryTimeout,
        maxLineLength: form.maxLineLength,
        fileCacheSeconds: form.fileCacheSeconds,
        maxScanFiles: form.maxScanFiles,
      },
      geo: {
        enable: form.geoEnable,
        xdbPath: form.geoXdbPath.trim(),
      },
      threat: {
        enable: form.threatEnable,
        countScanner: form.threatCountScanner,
        ignorePaths: form.threatIgnorePathsText.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
        ignoreIps: form.threatIgnoreIpsText.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
        ignoreSites: form.threatIgnoreSitesText.split(/\r?\n/).map(s => s.trim()).filter(Boolean),
      },
    }
    if (form.clearAiKey) body.clearAiApiKey = true
    else if (form.aiKey.trim()) body.aiApiKey = form.aiKey.trim()
    await api.saveSettings(body)
    message.success('设置已保存')
    if (form.listen.trim() !== settings.value?.server.listen) {
      message.warning('监听地址已修改，需要重启服务后生效')
    }
    await load()
  } catch (e: any) {
    message.error(e instanceof ApiError ? e.message : '保存失败')
  } finally {
    saving.value = false
  }
}

async function testAi() {
  aiTesting.value = true
  aiTestResult.value = null
  try {
    // 先保存再测试，确保服务端使用最新配置
    await save()
    aiTestResult.value = await api.aiTest()
  } catch (e: any) {
    aiTestResult.value = { ok: false, message: e instanceof ApiError ? e.message : '测试失败', elapsedMs: 0 }
  } finally {
    aiTesting.value = false
  }
}

async function changePassword() {
  if (!pwdOld.value || !pwdNew.value) { message.warning('请填写原密码和新密码'); return }
  if (pwdNew.value.length < 8) { message.warning('新密码至少 8 位'); return }
  if (pwdNew.value !== pwdNew2.value) { message.warning('两次输入的新密码不一致'); return }
  pwdSaving.value = true
  try {
    const res = await api.changePassword(pwdOld.value, pwdNew.value, pwdUsername.value.trim() || undefined)
    message.success('账号/密码已修改，其他会话已失效')
    pwdModal.value = false
    pwdOld.value = pwdNew.value = pwdNew2.value = pwdUsername.value = ''
    if (res.username && settings.value) {
      settings.value.adminUsername = res.username
      await auth.check()
    }
  } catch (e: any) {
    message.error(e instanceof ApiError ? e.message : '修改失败')
  } finally {
    pwdSaving.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">设置</h1>
        <div class="page-sub">站点日志目录、AI 接口、账号密码与查询参数。设置保存在服务器的 config.yaml 中</div>
      </div>
      <div class="row">
        <NButton @click="pwdModal = true">修改账号/密码</NButton>
        <NButton type="primary" :loading="saving" :disabled="loading" @click="save">保存设置</NButton>
      </div>
    </div>

    <div v-if="loading" class="empty">正在加载设置…</div>

    <div v-else class="settings-grid">
      <!-- 日志目录 -->
      <div class="panel">
        <div class="panel-head"><span class="panel-title">IIS 站点与日志目录</span></div>
        <div class="panel-pad">
          <div class="field">
            <label>applicationHost.config 路径（留空使用默认位置）</label>
            <NInput v-model:value="form.iisConfigPath" placeholder="默认：C:\Windows\System32\inetsrv\config\applicationHost.config" />
            <div class="hint">自动读取站点名、站点 ID 与日志目录；读取不到时可手工添加日志目录。</div>
          </div>
          <div class="field">
            <label>手工添加的日志目录（每行一个）</label>
            <NInput v-model:value="form.logDirsText" type="textarea" :autosize="{ minRows: 3, maxRows: 8 }" placeholder="例如：&#10;D:\inetpub\logs\LogFiles&#10;E:\sites\mysite\logs" />
            <div class="hint">支持 LogFiles 根目录（自动发现 W3SVC* 子目录）或具体站点日志目录。修改后立即重新扫描。</div>
          </div>
          <div class="field">
            <label>时区</label>
            <NInput v-model:value="form.timeZone" placeholder="Local 或 IANA 时区，如 Asia/Shanghai" />
            <div class="hint">IIS 日志时间为 UTC，界面按此时区展示和过滤。默认使用服务器本地时区。</div>
          </div>
        </div>
      </div>

      <!-- AI -->
      <div class="panel">
        <div class="panel-head"><span class="panel-title">AI 大模型（OpenAI 兼容接口）</span></div>
        <div class="panel-pad">
          <div class="field">
            <label>Base URL</label>
            <NInput v-model:value="form.aiBaseUrl" placeholder="https://api.deepseek.com/v1" />
            <div class="hint">兼容 DeepSeek、通义千问、OpenAI、Ollama 等 /chat/completions 接口。</div>
          </div>
          <div class="field">
            <label>模型</label>
            <NInput v-model:value="form.aiModel" placeholder="deepseek-chat" />
          </div>
          <div class="field">
            <label>API Key</label>
            <NInput v-model:value="form.aiKey" type="password" show-password-on="click"
              :placeholder="form.hasApiKey ? `已配置（来源：${form.apiKeySource === 'env' ? '环境变量' : '配置文件'}），留空保持不变` : '请输入 API Key'" />
            <div class="row" style="margin-top: 6px">
              <label v-if="form.hasApiKey && form.apiKeySource === 'config'" class="check-label"><input type="checkbox" v-model="form.clearAiKey" /> 清除已保存的 Key</label>
            </div>
          </div>
          <div class="field-row">
            <div class="field">
              <label>超时（秒）</label>
              <NInputNumber v-model:value="form.aiTimeout" :min="5" :max="600" style="width: 100%" />
            </div>
            <div class="field">
              <label>最大输出 Token</label>
              <NInputNumber v-model:value="form.aiMaxTokens" :min="64" :max="32000" style="width: 100%" />
            </div>
            <div class="field">
              <label>抽样日志条数</label>
              <NInputNumber v-model:value="form.aiSampleRows" :min="1" :max="300" style="width: 100%" />
            </div>
          </div>
          <div class="row" style="margin-top: 10px">
            <NButton :loading="aiTesting" @click="testAi">保存并测试连接</NButton>
            <span v-if="aiTestResult" class="small" :style="{ color: aiTestResult.ok ? 'var(--success)' : 'var(--danger)' }">
              {{ aiTestResult.ok ? '✓' : '✗' }} {{ aiTestResult.message }}<template v-if="aiTestResult.elapsedMs">（{{ aiTestResult.elapsedMs }} ms）</template>
            </span>
          </div>
        </div>
      </div>

      <!-- 访问与安全 -->
      <div class="panel">
        <div class="panel-head"><span class="panel-title">访问与安全</span></div>
        <div class="panel-pad">
          <div class="field">
            <label>监听地址</label>
            <NInput v-model:value="form.listen" placeholder="127.0.0.1:18080" />
            <div v-if="isRemoteListen && !form.tlsCert.trim()" class="error-box" style="margin-top: 6px">
              非本机监听必须配置 TLS 证书，否则服务将拒绝启动。请填写下方证书路径，或改回 127.0.0.1。
            </div>
          </div>
          <div class="field">
            <label>TLS 证书（PFX 路径，或粘贴 PEM 文本）</label>
            <NInput v-model:value="form.tlsCert" type="textarea" :autosize="{ minRows: 2, maxRows: 8 }" placeholder="例如：C:\ProgramData\IISLogs\cert.pfx，或直接粘贴 -----BEGIN CERTIFICATE----- 开头的 PEM 文本" />
          </div>
          <div class="field">
            <label>TLS 私钥（PEM 时填写，PFX 留空）</label>
            <NInput v-model:value="form.tlsKey" type="textarea" :autosize="{ minRows: 2, maxRows: 8 }" placeholder="例如：C:\ProgramData\IISLogs\key.pem，或直接粘贴 -----BEGIN PRIVATE KEY----- 开头的 PEM 文本" />
          </div>
          <div class="field">
            <label>会话空闲超时（分钟）</label>
            <NInputNumber v-model:value="form.sessionIdleMinutes" :min="5" :max="1440" style="width: 180px" />
          </div>
          <div class="warn-box">
            修改监听地址或 TLS 配置后需要重启服务生效（Windows 服务下运行 <code>iis-logs stop && iis-logs start</code>）。远程访问时请确保防火墙仅对可信网段开放端口，并优先使用 HTTPS。
          </div>
        </div>
      </div>

      <!-- 查询与导出 -->
      <div class="panel">
        <div class="panel-head"><span class="panel-title">查询与导出</span></div>
        <div class="panel-pad">
          <div class="field-row">
            <div class="field">
              <label>统计并行度</label>
              <NInputNumber v-model:value="form.scanConcurrency" :min="1" :max="16" style="width: 100%" />
            </div>
            <div class="field">
              <label>单次查询超时（秒）</label>
              <NInputNumber v-model:value="form.queryTimeout" :min="5" :max="600" style="width: 100%" />
            </div>
            <div class="field">
              <label>最大扫描文件数</label>
              <NInputNumber v-model:value="form.maxScanFiles" :min="1" :max="5000" style="width: 100%" />
            </div>
          </div>
          <div class="field-row" style="margin-top: 8px">
            <div class="field">
              <label>导出最大行数</label>
              <NInputNumber v-model:value="form.exportMaxRows" :min="100" :max="10000000" :step="10000" style="width: 100%" />
            </div>
            <div class="field">
              <label>文件列表缓存（秒）</label>
              <NInputNumber v-model:value="form.fileCacheSeconds" :min="0" :max="3600" style="width: 100%" />
            </div>
            <div class="field">
              <label>单行最大字节</label>
              <NInputNumber v-model:value="form.maxLineLength" :min="4096" :max="1048576" :step="4096" style="width: 100%" />
            </div>
          </div>
          <div class="hint" style="margin-top: 10px">修改后保存即可生效，无需重启。AI 与站点目录设置同样即时生效。</div>
        </div>
      </div>

      <!-- IP 归属地与爬虫识别 -->
      <div class="panel" style="grid-column: 1 / -1">
        <div class="panel-head"><span class="panel-title">IP 归属地与爬虫识别</span></div>
        <div class="panel-pad">
          <div class="field">
            <label class="check-label" style="font-weight: 600; color: #475467">
              <input type="checkbox" v-model="form.geoEnable" /> 启用 IP 归属地查询（离线 ip2region 库，不联网）
            </label>
            <div class="hint">使用内置的 ip2region IPv4 离线库，自动解压到数据目录，单机即可查询国家/省/市/运营商。IPv6 地址和未收录 IP 显示为空。</div>
          </div>
          <div class="field">
            <label>自定义 xdb 文件路径（可选）</label>
            <NInput v-model:value="form.geoXdbPath" placeholder="留空使用内置库；可填写更新版 ip2region_v4.xdb 的路径" />
            <div class="hint">爬虫/搜索引擎识别按 User-Agent 规则内置，无需配置；覆盖百度、Google、必应、搜狗、360、神马、字节、DuckDuckGo、Yandex，以及 GPTBot、ClaudeBot、PerplexityBot、AhrefsBot、SemrushBot、UptimeRobot、curl 等。</div>
          </div>
        </div>
      </div>

      <!-- 非法请求识别 -->
      <div class="panel" style="grid-column: 1 / -1">
        <div class="panel-head"><span class="panel-title">非法 / 攻击请求识别</span></div>
        <div class="panel-pad">
          <div class="field-row">
            <label class="check-label"><input type="checkbox" v-model="form.threatEnable" /> 启用非法/攻击请求识别（SQL注入、XSS、目录穿越、命令注入、WebShell、扫描探测、可疑方法/UA）</label>
            <label class="check-label"><input type="checkbox" v-model="form.threatCountScanner" /> 「漏洞扫描探测」计入非法请求总数与高亮</label>
          </div>
          <div class="hint">关掉「计入扫描探测」后，扫描器探测不再算作非法请求（噪音大时可关），但 SQL注入/XSS 等仍照常统计；这类仍可在查询页按 <code>threat_category = scanner</code> 单独查看。</div>
          <div class="field-row" style="margin-top: 12px; align-items: start">
            <div class="field" style="margin-bottom:0">
              <label>忽略路径（每行一个，命中即不判为非法）</label>
              <NInput v-model:value="form.threatIgnorePathsText" type="textarea" :autosize="{ minRows: 3, maxRows: 8 }" placeholder="例如：&#10;/ueditor/net/upload&#10;/kindeditor/&#10;/my-admin/dashboard" />
            </div>
            <div class="field" style="margin-bottom:0">
              <label>忽略来源 IP（支持 * 前缀）</label>
              <NInput v-model:value="form.threatIgnoreIpsText" type="textarea" :autosize="{ minRows: 3, maxRows: 8 }" placeholder="例如：&#10;10.0.0.*&#10;203.0.113.7&#10;你的巡检/监控/合作方 IP" />
            </div>
            <div class="field" style="margin-bottom:0">
              <label>忽略站点（整站不判非法）</label>
              <NInput v-model:value="form.threatIgnoreSitesText" type="textarea" :autosize="{ minRows: 3, maxRows: 8 }" placeholder="每行一个站点名（精确匹配）" />
            </div>
          </div>
          <div class="hint">忽略规则用于豁免你站点自身的正常应用路径/内网来源，避免把编辑器、后台、监控等的正常访问误判为攻击。保存后即时生效，并触发相关统计重算。</div>
        </div>
      </div>
    </div>

    <!-- 修改账号与密码 -->
    <NModal v-model:show="pwdModal" preset="card" title="修改管理员账号与密码" style="width: 420px">
      <div class="field">
        <label>当前账号</label>
        <NInput :value="settings?.adminUsername || auth.username" disabled />
      </div>
      <div class="field">
        <label>新账号（留空则不修改）</label>
        <NInput v-model:value="pwdUsername" placeholder="2~32 位字母、数字、下划线、点、@、短横线" />
      </div>
      <div class="field">
        <label>原密码</label>
        <NInput v-model:value="pwdOld" type="password" show-password-on="click" />
      </div>
      <div class="field">
        <label>新密码（至少 8 位）</label>
        <NInput v-model:value="pwdNew" type="password" show-password-on="click" />
      </div>
      <div class="field">
        <label>确认新密码</label>
        <NInput v-model:value="pwdNew2" type="password" show-password-on="click" @keyup.enter="changePassword" />
      </div>
      <div class="hint">修改成功后其他已登录会话会失效，当前浏览器保持登录。</div>
      <template #footer>
        <div class="row" style="justify-content: flex-end">
          <NButton @click="pwdModal = false">取消</NButton>
          <NButton type="primary" :loading="pwdSaving" @click="changePassword">确认修改</NButton>
        </div>
      </template>
    </NModal>
  </div>
</template>

<style scoped>
.settings-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; align-items: start; }
.field { margin-bottom: 14px; }
.field > label { display: block; font-size: 12.5px; font-weight: 600; color: #475467; margin-bottom: 6px; }
.field-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
.hint { font-size: 12px; color: var(--muted); margin-top: 5px; line-height: 1.55; }
.check-label { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: #475467; cursor: pointer; }
@media (max-width: 1100px) { .settings-grid { grid-template-columns: 1fr; } }
</style>
