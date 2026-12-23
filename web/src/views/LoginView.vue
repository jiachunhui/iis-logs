<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '../stores/auth'
import { ApiError } from '../api'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const username = ref('')
const password = ref('')
const confirm = ref('')
const loading = ref(false)
const error = ref('')
const mode = ref<'login' | 'setup'>('login')

onMounted(async () => {
  await auth.check()
  if (auth.needSetup) mode.value = 'setup'
})

async function submit() {
  error.value = ''
  if (!password.value) { error.value = '请输入密码'; return }
    if (mode.value === 'setup') {
      if (!username.value.trim()) { error.value = '请输入管理员账号'; return }
      if (username.value.trim().length < 2) { error.value = '账号长度至少 2 位'; return }
      if (password.value.length < 8) { error.value = '密码长度至少 8 位'; return }
    if (password.value !== confirm.value) { error.value = '两次输入的密码不一致'; return }
  }
  loading.value = true
  try {
    if (mode.value === 'setup') {
      await auth.setup(username.value.trim(), password.value)
    } else {
      await auth.login(username.value.trim(), password.value)
    }
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/overview'
    router.replace(redirect)
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : '登录失败，请重试'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-wrap">
    <div class="login-card">
      <div class="login-brand">
        <div class="mark">IL</div>
        <div>
          <div class="title">IIS Logs</div>
          <div class="sub">IIS 日志查看与分析工具</div>
        </div>
      </div>

      <template v-if="mode === 'login'">
        <h2 class="heading">登录</h2>
        <p class="hint">使用服务器上配置的管理员账号登录。</p>
        <form @submit.prevent="submit">
          <label class="field-label">账号</label>
          <input class="input" v-model="username" autocomplete="username" placeholder="请输入账号" />
          <label class="field-label">密码</label>
          <input class="input" v-model="password" type="password" autocomplete="current-password" placeholder="请输入密码" autofocus />
          <div v-if="error" class="error-box" style="margin-top: 12px">{{ error }}</div>
          <button class="btn" type="submit" :disabled="loading">{{ loading ? '登录中…' : '登录' }}</button>
        </form>
        <div class="foot-note">
          首次使用请在服务器上运行 <code>iis-logs init</code> 初始化管理员账号。
        </div>
      </template>

      <template v-else>
        <h2 class="heading">初始化管理员账号</h2>
        <p class="hint">
          尚未初始化管理员账号。出于安全考虑，仅允许从服务器本机（127.0.0.1）完成初始化。
        </p>
        <div v-if="!auth.canSetup" class="warn-box" style="margin-bottom: 12px">
          当前不是从本机访问，无法完成初始化。请登录服务器，在本机浏览器打开
          <span class="mono">http://127.0.0.1:18080</span> 访问此页面，或在命令行运行
          <code>iis-logs init</code>。
        </div>
        <form v-else @submit.prevent="submit">
          <label class="field-label">管理员账号</label>
          <input class="input" v-model="username" autocomplete="username" placeholder="设置管理员账号（如 admin）" />
          <label class="field-label">密码（至少 8 位）</label>
          <input class="input" v-model="password" type="password" autocomplete="new-password" placeholder="设置密码" />
          <label class="field-label">确认密码</label>
          <input class="input" v-model="confirm" type="password" autocomplete="new-password" placeholder="再次输入密码" />
          <div v-if="error" class="error-box" style="margin-top: 12px">{{ error }}</div>
          <button class="btn" type="submit" :disabled="loading">{{ loading ? '初始化中…' : '创建账号并登录' }}</button>
        </form>
        <button class="link-btn" @click="mode = 'login'; error = ''">切换到登录</button>
      </template>
    </div>
  </div>
</template>

<style scoped>
.login-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  background:
    radial-gradient(900px 500px at 15% 0%, rgba(59, 130, 246, 0.14), transparent 60%),
    radial-gradient(700px 400px at 100% 100%, rgba(99, 102, 241, 0.12), transparent 60%),
    var(--bg);
}
.login-card {
  width: 100%;
  max-width: 400px;
  background: #fff;
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 28px 28px 22px;
  box-shadow: 0 12px 40px rgba(15, 23, 42, 0.08);
}
.login-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 22px;
}
.mark {
  width: 40px; height: 40px; border-radius: 11px;
  background: linear-gradient(135deg, #2563eb, #6366f1);
  color: #fff; font-weight: 800; font-size: 15px;
  display: flex; align-items: center; justify-content: center;
}
.title { font-size: 17px; font-weight: 750; letter-spacing: -0.01em; }
.sub { font-size: 12.5px; color: var(--muted); margin-top: 2px; }
.heading { font-size: 19px; font-weight: 700; margin: 0 0 4px; }
.hint { color: var(--muted); font-size: 13px; margin: 0 0 16px; line-height: 1.5; }
.field-label { display: block; font-size: 12.5px; color: #475467; margin: 12px 0 5px; font-weight: 500; }
.input {
  width: 100%;
  height: 38px;
  border: 1px solid #d5dbe5;
  border-radius: 8px;
  padding: 0 11px;
  font-size: 14px;
  outline: none;
  transition: border-color .15s, box-shadow .15s;
  background: #fff;
}
.input:focus { border-color: var(--primary); box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12); }
.btn {
  margin-top: 18px;
  width: 100%;
  height: 38px;
  border: none;
  border-radius: 8px;
  background: var(--primary);
  color: #fff;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  transition: background .15s;
}
.btn:hover:not(:disabled) { background: #1d4ed8; }
.btn:disabled { opacity: .6; cursor: not-allowed; }
.foot-note { margin-top: 16px; font-size: 12px; color: var(--muted); line-height: 1.6; }
.foot-note code, .warn-box code { background: #f1f4f9; padding: 1px 5px; border-radius: 4px; }
.link-btn {
  margin-top: 12px;
  background: transparent;
  border: none;
  color: var(--primary);
  font-size: 12.5px;
  cursor: pointer;
  padding: 0;
}
</style>
