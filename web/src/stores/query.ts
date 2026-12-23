import { defineStore } from 'pinia'
import type { FilterCondition, FilterGroup, QueryRequest } from '../api/types'

function defaultFilter(): FilterGroup {
  return { logic: 'and', conditions: [], groups: [] }
}

function pad(n: number) { return n < 10 ? '0' + n : '' + n }
export function fmtLocal(d: Date) {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export const useQueryStore = defineStore('query', {
  state: () => ({
    site: 'all',
    from: '' as string,
    to: '' as string,
    search: '',
    filter: defaultFilter(),
    decodeUrl: false,
    limit: 100,
    // 记录当前结果，供 AI 页面复用
    lastQuestion: '',
    lastContext: '',
    lastAnswer: '',
  }),
  actions: {
    setRange(kind: 'today' | 'yesterday' | '7d' | '30d' | 'all' | 'custom', from = '', to = '') {
      const now = new Date()
      const end = new Date(now.getTime() + 60_000)
      if (kind === 'all') { this.from = ''; this.to = ''; return }
      if (kind === 'custom') { this.from = from; this.to = to; return }
      let start: Date
      if (kind === 'today') {
        start = new Date(now.getFullYear(), now.getMonth(), now.getDate())
      } else if (kind === 'yesterday') {
        const y = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1)
        this.from = fmtLocal(y)
        this.to = fmtLocal(new Date(now.getFullYear(), now.getMonth(), now.getDate()))
        return
      } else if (kind === '7d') {
        start = new Date(now.getTime() - 7 * 24 * 3600 * 1000)
      } else {
        start = new Date(now.getTime() - 30 * 24 * 3600 * 1000)
      }
      this.from = fmtLocal(start)
      this.to = fmtLocal(end)
    },
    addCondition(c: FilterCondition) {
      this.filter.conditions.push(c)
    },
    removeCondition(i: number) {
      this.filter.conditions.splice(i, 1)
    },
    clearFilter() {
      this.filter = defaultFilter()
      this.search = ''
      this.decodeUrl = false
    },
    applyFilterGroup(g: FilterGroup) {
      this.filter = {
        logic: g.logic === 'or' ? 'or' : 'and',
        conditions: (g.conditions || []).map(c => ({ ...c })),
        groups: g.groups || [],
      }
    },
    buildQuery(extra: Partial<QueryRequest> = {}): QueryRequest {
      const filter: FilterGroup = {
        logic: this.filter.logic,
        conditions: this.filter.conditions.filter(c => c.field && c.op),
        groups: this.filter.groups,
      }
      return {
        site: this.site === 'all' ? undefined : this.site,
        from: this.from || undefined,
        to: this.to || undefined,
        search: this.search.trim() || undefined,
        filter: filter.conditions.length || filter.groups.length ? filter : undefined,
        decodeUrl: this.decodeUrl,
        sort: 'desc',
        limit: this.limit,
        ...extra,
      }
    },
  },
})
