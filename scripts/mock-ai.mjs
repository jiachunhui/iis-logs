// 本地 mock OpenAI 兼容服务，用于开发与联调（不用于生产）
import http from 'node:http'

const port = Number(process.env.MOCK_AI_PORT || 18999)

http.createServer((req, res) => {
  if (req.method !== 'POST' || !req.url.endsWith('/chat/completions')) {
    res.writeHead(404, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ error: { message: 'not found' } }))
    return
  }
  let body = ''
  req.on('data', c => { body += c })
  req.on('end', () => {
    let payload = {}
    try { payload = JSON.parse(body) } catch {}
    const stream = payload.stream === true
    if (!stream) {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({
        id: 'mock-1', object: 'chat.completion', model: payload.model || 'mock',
        choices: [{ index: 0, message: { role: 'assistant', content: '连接正常（mock 模型响应）' }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 5, completion_tokens: 8, total_tokens: 13 },
      }))
      return
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive' })
    const chunks = [
      '## 结论\n',
      '当前结果中 5xx 错误共 **150** 条，占比约 **30%**，主要集中在 `/api/users`、`/checkout` 等接口。\n\n',
      '## 依据\n',
      '- 状态码分布：500=50，502=50，503=50\n',
      '- P95 耗时约 3.8 秒，慢请求与 5xx 高度重合\n\n',
      '## 可能原因\n',
      '1. 上游依赖响应缓慢，导致网关超时返回 502/503；\n',
      '2. 应用线程池或数据库连接池在高峰期耗尽。\n\n',
      '## 排查建议\n',
      '- 结合具体时间点查看应用日志和事件日志；\n',
      '- 对 `/api/users` 与 `/checkout` 的依赖调用做超时与重试检查。\n',
    ]
    let i = 0
    const timer = setInterval(() => {
      if (i >= chunks.length) {
        clearInterval(timer)
        res.write('data: ' + JSON.stringify({ choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 1200, completion_tokens: 260 } }) + '\n\n')
        res.write('data: [DONE]\n\n')
        res.end()
        return
      }
      res.write('data: ' + JSON.stringify({ choices: [{ index: 0, delta: { content: chunks[i] }, finish_reason: null }] }) + '\n\n')
      i++
    }, 120)
  })
}).listen(port, '127.0.0.1', () => console.log('mock AI listening on http://127.0.0.1:' + port))
