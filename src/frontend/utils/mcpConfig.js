export function buildMcpConfig(format, endpoint, token) {
  const authorization = `Bearer ${token}`
  if (format === 'toml')
    return `[mcp_servers.cfsm]\nurl = ${JSON.stringify(endpoint)}\nhttp_headers = { Authorization = ${JSON.stringify(authorization)} }\n`
  return JSON.stringify(
    { mcpServers: { cfsm: { type: 'http', url: endpoint, headers: { Authorization: authorization } } } },
    null,
    2
  )
}

export function mcpConfigFilename(format) {
  return format === 'toml' ? 'cfsm-mcp.toml' : 'cfsm-mcp.json'
}
