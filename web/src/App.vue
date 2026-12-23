<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { NConfigProvider, NMessageProvider, NDialogProvider, zhCN, dateZhCN } from 'naive-ui'
import { useAuthStore } from './stores/auth'
import { api } from './api'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const version = ref('')

onMounted(async () => {
  try { version.value = (await api.health()).version || '' } catch { /* ignore */ }
})

const isLogin = computed(() => route.path === '/login')

async function logout() {
  await auth.logout()
  router.push('/login')
}
</script>

<template>
  <NConfigProvider :locale="zhCN" :date-locale="dateZhCN" :theme-overrides="{
    common: { primaryColor: '#2563eb', primaryColorHover: '#1d4ed8', primaryColorPressed: '#1e40af', borderRadius: '8px' },
  }">
    <NMessageProvider>
      <NDialogProvider>
        <div v-if="!isLogin && auth.authenticated" class="shell">
          <aside class="sidebar">
            <div class="brand">
              <div class="brand-mark">IL</div>
              <div>
                <div class="brand-name">IIS Logs</div>
                <div class="brand-sub">日志查看与分析</div>
              </div>
            </div>
            <nav class="nav">
              <router-link to="/overview" class="nav-item" active-class="active">
                <span class="nav-dot"></span>总览
              </router-link>
              <router-link to="/logs" class="nav-item" active-class="active">
                <span class="nav-dot"></span>日志查询
              </router-link>
              <router-link to="/ai" class="nav-item" active-class="active">
                <span class="nav-dot"></span>AI 分析
              </router-link>
              <router-link to="/settings" class="nav-item" active-class="active">
                <span class="nav-dot"></span>设置
              </router-link>
            </nav>
            <div class="sidebar-foot">
              <div class="user-line">
                <span class="avatar">{{ (auth.username || 'A').slice(0, 1).toUpperCase() }}</span>
                <span class="ellipsis">{{ auth.username }}</span>
              </div>
              <button class="logout-btn" @click="logout">退出登录</button>
              <div v-if="version" class="version-line">v{{ version }}</div>
            </div>
          </aside>
          <main class="main">
            <router-view />
          </main>
        </div>
        <router-view v-else />
      </NDialogProvider>
    </NMessageProvider>
  </NConfigProvider>
</template>

<style scoped>
.shell {
  display: flex;
  min-height: 100vh;
}
.sidebar {
  width: 208px;
  flex-shrink: 0;
  background: #0f172a;
  color: #cbd5e1;
  display: flex;
  flex-direction: column;
  position: sticky;
  top: 0;
  height: 100vh;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 20px 18px 16px;
}
.brand-mark {
  width: 34px; height: 34px;
  border-radius: 9px;
  background: linear-gradient(135deg, #3b82f6, #6366f1);
  color: #fff;
  font-weight: 800;
  font-size: 13px;
  display: flex; align-items: center; justify-content: center;
  letter-spacing: -0.5px;
}
.brand-name { color: #fff; font-weight: 700; font-size: 15px; letter-spacing: -0.01em; }
.brand-sub { font-size: 11px; color: #7c8aa5; margin-top: 1px; }
.nav {
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1;
}
.nav-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 12px;
  border-radius: 8px;
  color: #a8b5c9;
  font-size: 13.5px;
  transition: all .15s ease;
}
.nav-item:hover { background: rgba(255,255,255,0.06); color: #fff; }
.nav-item.active { background: rgba(59, 130, 246, 0.18); color: #fff; font-weight: 600; }
.nav-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; opacity: .6; }
.nav-item.active .nav-dot { background: #60a5fa; opacity: 1; box-shadow: 0 0 0 3px rgba(96,165,250,0.25); }
.sidebar-foot {
  padding: 14px 14px 18px;
  border-top: 1px solid rgba(255,255,255,0.07);
}
.user-line {
  display: flex; align-items: center; gap: 8px;
  color: #dbe3ef; font-size: 13px; margin-bottom: 10px;
}
.avatar {
  width: 24px; height: 24px; border-radius: 50%;
  background: #334155; color: #e2e8f0;
  display: inline-flex; align-items: center; justify-content: center;
  font-size: 11px; font-weight: 700;
}
.logout-btn {
  width: 100%;
  border: 1px solid rgba(255,255,255,0.12);
  background: transparent;
  color: #b6c2d6;
  border-radius: 8px;
  padding: 7px 10px;
  font-size: 12.5px;
  cursor: pointer;
  transition: all .15s;
}
.logout-btn:hover { background: rgba(255,255,255,0.07); color: #fff; }
.version-line { margin-top: 8px; font-size: 11px; color: #7c8ba1; text-align: center; }
.main {
  flex: 1;
  min-width: 0;
  overflow-x: hidden;
}
@media (max-width: 860px) {
  .sidebar { width: 60px; }
  .brand > div, .nav-item { font-size: 0; }
  .nav-item { justify-content: center; padding: 10px 0; }
  .brand { padding: 14px 10px; justify-content: center; }
  .user-line span:last-child { display: none; }
  .user-line { justify-content: center; }
  .logout-btn { font-size: 0; padding: 6px 0; }
  .logout-btn::after { content: '退'; font-size: 12px; }
}
</style>
