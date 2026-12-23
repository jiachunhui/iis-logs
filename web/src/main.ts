import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createWebHistory } from 'vue-router'
import App from './App.vue'
import { useAuthStore } from './stores/auth'
import './style.css'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('./views/LoginView.vue'), meta: { public: true } },
    { path: '/', redirect: '/overview' },
    { path: '/overview', name: 'overview', component: () => import('./views/OverviewView.vue') },
    { path: '/logs', name: 'logs', component: () => import('./views/LogsView.vue') },
    { path: '/ai', name: 'ai', component: () => import('./views/AiView.vue') },
    { path: '/settings', name: 'settings', component: () => import('./views/SettingsView.vue') },
    { path: '/:pathMatch(.*)*', redirect: '/overview' },
  ],
})

const app = createApp(App)
const pinia = createPinia()
app.use(pinia)

const auth = useAuthStore()
let ready: Promise<void> | null = null
ready = auth.check().finally(() => { ready = null })

router.beforeEach(async (to) => {
  if (!auth.checked) await auth.check()
  if (!to.meta.public && !auth.authenticated) {
    return { path: '/login', query: { redirect: to.fullPath } }
  }
  if (to.path === '/login' && auth.authenticated) {
    return { path: '/overview' }
  }
  return true
})

app.use(router)
app.mount('#app')
