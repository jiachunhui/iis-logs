import { defineStore } from 'pinia'
import { api } from '../api'

interface MeResponse {
  authenticated: boolean
  username?: string
  needSetup: boolean
  canSetup: boolean
  configured: boolean
}

export const useAuthStore = defineStore('auth', {
  state: () => ({
    authenticated: false,
    username: '',
    needSetup: false,
    canSetup: false,
    configured: false,
    checked: false,
  }),
  actions: {
    async check() {
      try {
        const me = await api.me() as MeResponse
        this.authenticated = !!me.authenticated
        this.username = me.username || ''
        this.needSetup = !!me.needSetup
        this.canSetup = !!me.canSetup
        this.configured = !!me.configured
      } catch {
        this.authenticated = false
      } finally {
        this.checked = true
      }
    },
    async login(username: string, password: string) {
      await api.login(username, password)
      await this.check()
    },
    async setup(username: string, password: string) {
      await api.setup(username, password)
      await this.check()
    },
    async logout() {
      try { await api.logout() } catch { /* ignore */ }
      this.authenticated = false
      this.username = ''
    },
  },
})
