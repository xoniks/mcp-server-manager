import { invoke } from '@tauri-apps/api/core'
import { useEffect, useMemo, useState } from 'react'
import './App.css'

type Client = 'claudeDesktop' | 'cursor'

type Server = {
  name: string
  client: Client
  command: string | null
}

type ServerHealth = {
  name: string
  client: Client
  command: string | null
  status: 'healthy' | 'warning' | 'failed'
  reason: string
}

type LifecycleServer = Server & {
  disabled: boolean
}

type AddServerForm = {
  name: string
  command: string
  args: string
  client: Client
}

type BackendErrorCode =
  | 'missingConfigFile'
  | 'malformedJson'
  | 'permissionDenied'
  | 'emptyCommand'
  | 'validation'
  | 'notFound'
  | 'io'
  | 'process'
  | 'state'

type BackendError = {
  code: BackendErrorCode | string
  message: string
  client?: Client
  serverName?: string
  path?: string
}

type InventoryResponse = {
  servers: Server[]
  errors: BackendError[]
}

function formatClient(client: Client): string {
  if (client === 'claudeDesktop') {
    return 'Claude'
  }

  return 'Cursor'
}

function serverKey(server: Pick<Server, 'client' | 'name' | 'command'>): string {
  return `${server.client}::${server.name}::${server.command ?? ''}`
}

function serverIdentity(client: Client, name: string): string {
  return `${client}::${name}`
}

function formatHealthLabel(status: ServerHealth['status']): string {
  if (status === 'healthy') {
    return 'Healthy'
  }

  if (status === 'warning') {
    return 'Warning'
  }

  return 'Failed'
}

function parseArgsInput(input: string): string[] {
  return input
    .split(/[,\s]+/)
    .map((value) => value.trim())
    .filter(Boolean)
}

function isClient(value: unknown): value is Client {
  return value === 'claudeDesktop' || value === 'cursor'
}

function normalizeBackendError(input: unknown): BackendError {
  if (typeof input === 'string') {
    return {
      code: 'io',
      message: input,
    }
  }

  if (typeof input === 'object' && input !== null) {
    const data = input as Record<string, unknown>
    const client = isClient(data.client) ? data.client : undefined

    if (typeof data.message === 'string') {
      return {
        code: typeof data.code === 'string' ? data.code : 'io',
        message: data.message,
        client,
        serverName: typeof data.serverName === 'string' ? data.serverName : undefined,
        path: typeof data.path === 'string' ? data.path : undefined,
      }
    }

    if (typeof data.error === 'string') {
      return {
        code: 'io',
        message: data.error,
        client,
      }
    }
  }

  return {
    code: 'io',
    message: 'Unexpected backend error',
  }
}

function normalizeBackendErrorArray(input: unknown): BackendError[] {
  if (!Array.isArray(input)) {
    return []
  }

  return input
    .map((value) => normalizeBackendError(value))
    .filter((error) => error.message.trim().length > 0)
}

function splitInventoryErrors(errors: BackendError[]): {
  formErrors: BackendError[]
  serverErrorsByIdentity: Record<string, BackendError>
} {
  const formErrors: BackendError[] = []
  const serverErrorsByIdentity: Record<string, BackendError> = {}

  for (const error of errors) {
    if (error.client && error.serverName) {
      serverErrorsByIdentity[serverIdentity(error.client, error.serverName)] = error
    } else {
      formErrors.push(error)
    }
  }

  return { formErrors, serverErrorsByIdentity }
}

function App() {
  const [servers, setServers] = useState<Server[]>([])
  const [disabledByKey, setDisabledByKey] = useState<Record<string, Server>>({})
  const [loading, setLoading] = useState(true)
  const [inventoryFatalError, setInventoryFatalError] = useState<BackendError | null>(null)
  const [inventoryFormErrors, setInventoryFormErrors] = useState<BackendError[]>([])
  const [inventoryServerErrorsByIdentity, setInventoryServerErrorsByIdentity] = useState<Record<string, BackendError>>(
    {},
  )
  const [healthByServerKey, setHealthByServerKey] = useState<Record<string, ServerHealth>>({})
  const [checkingHealth, setCheckingHealth] = useState(false)
  const [healthError, setHealthError] = useState<BackendError | null>(null)
  const [rowActionErrorsByIdentity, setRowActionErrorsByIdentity] = useState<Record<string, BackendError>>({})
  const [formError, setFormError] = useState<BackendError | null>(null)
  const [actionMessage, setActionMessage] = useState<string | null>(null)
  const [busyByServerKey, setBusyByServerKey] = useState<Record<string, boolean>>({})
  const [adding, setAdding] = useState(false)
  const [addForm, setAddForm] = useState<AddServerForm>({
    name: '',
    command: '',
    args: '',
    client: 'claudeDesktop',
  })

  const lifecycleRows = useMemo<LifecycleServer[]>(() => {
    const rows: LifecycleServer[] = []
    const seen = new Set<string>()

    for (const server of servers) {
      const key = serverKey(server)
      seen.add(key)
      rows.push({ ...server, disabled: false })
    }

    for (const disabledServer of Object.values(disabledByKey)) {
      const key = serverKey(disabledServer)
      if (seen.has(key)) {
        continue
      }

      rows.push({ ...disabledServer, disabled: true })
    }

    return rows
  }, [servers, disabledByKey])

  const markBusy = (key: string, busy: boolean) => {
    setBusyByServerKey((previous) => {
      const next = { ...previous }
      if (busy) {
        next[key] = true
      } else {
        delete next[key]
      }
      return next
    })
  }

  const clearRowError = (identity: string) => {
    setRowActionErrorsByIdentity((previous) => {
      const next = { ...previous }
      delete next[identity]
      return next
    })
  }

  const refreshInventory = async () => {
    const response = await invoke<InventoryResponse>('list_mcp_servers')
    const resultServers = Array.isArray(response.servers) ? response.servers : []
    const errors = normalizeBackendErrorArray(response.errors)
    const split = splitInventoryErrors(errors)
    const activeKeys = new Set(resultServers.map((server) => serverKey(server)))

    setServers(resultServers)
    setInventoryFatalError(null)
    setInventoryFormErrors(split.formErrors)
    setInventoryServerErrorsByIdentity(split.serverErrorsByIdentity)
    setDisabledByKey((previous) => {
      const next = { ...previous }
      for (const key of activeKeys) {
        delete next[key]
      }
      return next
    })
    setHealthByServerKey((previous) => {
      const next: Record<string, ServerHealth> = {}
      for (const server of resultServers) {
        const key = serverKey(server)
        if (previous[key]) {
          next[key] = previous[key]
        }
      }
      return next
    })
  }

  useEffect(() => {
    const loadServers = async () => {
      setLoading(true)
      try {
        await refreshInventory()
        setHealthError(null)
      } catch (loadError) {
        setInventoryFatalError(normalizeBackendError(loadError))
      } finally {
        setLoading(false)
      }
    }

    loadServers()
  }, [])

  const runHealthCheck = async () => {
    setCheckingHealth(true)
    setHealthError(null)

    try {
      const results = await invoke<ServerHealth[]>('check_mcp_servers_health')
      const nextState: Record<string, ServerHealth> = {}

      for (const result of results) {
        nextState[serverKey(result)] = result
      }

      setHealthByServerKey(nextState)
    } catch (checkError) {
      const normalized = normalizeBackendError(checkError)
      const errorIdentity =
        normalized.client !== undefined && normalized.serverName !== undefined
          ? serverIdentity(normalized.client, normalized.serverName)
          : null

      if (errorIdentity) {
        setRowActionErrorsByIdentity((previous) => ({
          ...previous,
          [errorIdentity]: normalized,
        }))
      } else {
        setHealthError(normalized)
      }
    } finally {
      setCheckingHealth(false)
    }
  }

  const handleToggleDisabled = async (server: LifecycleServer) => {
    const key = serverKey(server)
    const identity = serverIdentity(server.client, server.name)
    markBusy(key, true)
    clearRowError(identity)
    setActionMessage(null)

    try {
      if (server.disabled) {
        await invoke<string>('enable_mcp_server', {
          client: server.client,
          name: server.name,
        })

        setDisabledByKey((previous) => {
          const next = { ...previous }
          delete next[key]
          return next
        })
        setActionMessage(`Enabled '${server.name}'.`)
      } else {
        await invoke<string>('disable_mcp_server', {
          client: server.client,
          name: server.name,
        })

        setDisabledByKey((previous) => ({
          ...previous,
          [key]: { name: server.name, client: server.client, command: server.command },
        }))
        setActionMessage(`Disabled '${server.name}'.`)
      }

      await refreshInventory()
    } catch (toggleError) {
      const normalized = normalizeBackendError(toggleError)
      const targetIdentity =
        normalized.client && normalized.serverName
          ? serverIdentity(normalized.client, normalized.serverName)
          : identity
      setRowActionErrorsByIdentity((previous) => ({
        ...previous,
        [targetIdentity]: normalized,
      }))
    } finally {
      markBusy(key, false)
    }
  }

  const handleRemove = async (server: LifecycleServer) => {
    const key = serverKey(server)
    const identity = serverIdentity(server.client, server.name)
    markBusy(key, true)
    clearRowError(identity)
    setActionMessage(null)

    try {
      await invoke<string>('remove_mcp_server', {
        client: server.client,
        name: server.name,
        confirmed: true,
      })

      setDisabledByKey((previous) => {
        const next = { ...previous }
        delete next[key]
        return next
      })

      await refreshInventory()
      setActionMessage(`Removed '${server.name}'.`)
    } catch (removeError) {
      const normalized = normalizeBackendError(removeError)
      const targetIdentity =
        normalized.client && normalized.serverName
          ? serverIdentity(normalized.client, normalized.serverName)
          : identity
      setRowActionErrorsByIdentity((previous) => ({
        ...previous,
        [targetIdentity]: normalized,
      }))
    } finally {
      markBusy(key, false)
    }
  }

  const handleAddServer = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setAdding(true)
    setFormError(null)
    setActionMessage(null)

    const name = addForm.name.trim()
    const command = addForm.command.trim()
    const args = parseArgsInput(addForm.args)

    try {
      await invoke<string>('add_mcp_server', {
        client: addForm.client,
        name,
        command,
        args,
      })

      setAddForm((previous) => ({ ...previous, name: '', command: '', args: '' }))
      await refreshInventory()
      setActionMessage(`Added '${name}'.`)
    } catch (addError) {
      setFormError(normalizeBackendError(addError))
    } finally {
      setAdding(false)
    }
  }

  const hasRows = lifecycleRows.length > 0
  const summary = useMemo(() => {
    let healthy = 0
    let checked = 0
    let disabled = 0

    for (const server of lifecycleRows) {
      if (server.disabled) {
        disabled += 1
        continue
      }

      const health = healthByServerKey[serverKey(server)]
      if (!health) {
        continue
      }

      checked += 1
      if (health.status === 'healthy') {
        healthy += 1
      }
    }

    return {
      total: lifecycleRows.length,
      healthy,
      checked,
      disabled,
    }
  }, [lifecycleRows, healthByServerKey])

  return (
    <main className="inventory-page">
      <header className="inventory-header">
        <h1>MCP Server Manager</h1>
        <p>Unified dashboard for inventory, lifecycle, and health checks across Claude Desktop and Cursor.</p>
        <button
          type="button"
          className="run-health-button"
          onClick={runHealthCheck}
          disabled={loading || Boolean(inventoryFatalError) || servers.length === 0 || checkingHealth}
        >
          {checkingHealth ? 'Running Health Check...' : 'Run Health Check'}
        </button>
      </header>

      <section className="summary-strip" aria-label="Server status summary">
        <article className="summary-card">
          <span className="summary-label">Total Servers</span>
          <strong className="summary-value">{summary.total}</strong>
        </article>
        <article className="summary-card">
          <span className="summary-label">Healthy</span>
          <strong className="summary-value">{summary.healthy}</strong>
          <span className="summary-note">{summary.checked} checked</span>
        </article>
        <article className="summary-card">
          <span className="summary-label">Disabled</span>
          <strong className="summary-value">{summary.disabled}</strong>
        </article>
      </section>

      <section className="add-server-panel" aria-label="Add MCP server">
        <h2>Add Server</h2>
        <form className="add-server-form" onSubmit={handleAddServer}>
          <label>
            <span>Name</span>
            <input
              type="text"
              value={addForm.name}
              onChange={(event) => setAddForm((previous) => ({ ...previous, name: event.target.value }))}
              placeholder="my-server"
              required
            />
          </label>

          <label>
            <span>Client</span>
            <select
              value={addForm.client}
              onChange={(event) =>
                setAddForm((previous) => ({ ...previous, client: event.target.value as Client }))
              }
            >
              <option value="claudeDesktop">Claude</option>
              <option value="cursor">Cursor</option>
            </select>
          </label>

          <label>
            <span>Command</span>
            <input
              type="text"
              value={addForm.command}
              onChange={(event) => setAddForm((previous) => ({ ...previous, command: event.target.value }))}
              placeholder="node"
              required
            />
          </label>

          <label>
            <span>Args</span>
            <input
              type="text"
              value={addForm.args}
              onChange={(event) => setAddForm((previous) => ({ ...previous, args: event.target.value }))}
              placeholder="server.js --port 3000"
            />
          </label>

          <button type="submit" className="add-server-button" disabled={adding}>
            {adding ? 'Adding...' : 'Add Server'}
          </button>
        </form>

        <p className="add-server-hint">Args are split by spaces or commas.</p>

        {formError && <p className="inline-error">{formError.message}</p>}
        {inventoryFormErrors.length > 0 && (
          <ul className="inline-error-list">
            {inventoryFormErrors.map((entry, index) => (
              <li key={`${entry.code}-${entry.path ?? 'no-path'}-${index}`}>{entry.message}</li>
            ))}
          </ul>
        )}
      </section>

      {loading && <p className="status">Loading servers...</p>}
      {inventoryFatalError && <p className="status status-error">{inventoryFatalError.message}</p>}
      {healthError && <p className="status status-error">{healthError.message}</p>}
      {actionMessage && <p className="status status-success">{actionMessage}</p>}

      {!loading && !inventoryFatalError && !hasRows && (
        <p className="status">No MCP servers found in known config paths.</p>
      )}

      {!loading && !inventoryFatalError && hasRows && (
        <section className="server-list" aria-label="Discovered MCP servers">
          <div className="server-list-head">
            <span>Name</span>
            <span>Client</span>
            <span>Command</span>
            <span>Health</span>
            <span>Actions</span>
          </div>

          {lifecycleRows.map((server) => {
            const key = serverKey(server)
            const identity = serverIdentity(server.client, server.name)
            const health = server.disabled ? null : healthByServerKey[key]
            const healthLabel = server.disabled ? 'Disabled' : health ? formatHealthLabel(health.status) : 'Not checked'
            const healthClass = server.disabled
              ? 'health-disabled'
              : health
                ? `health-${health.status}`
                : 'health-unknown'

            const rowInlineError =
              rowActionErrorsByIdentity[identity] ?? inventoryServerErrorsByIdentity[identity] ?? null

            return (
              <article key={key} className={`server-row ${server.disabled ? 'server-row-disabled' : ''}`}>
                <span className="cell cell-name">{server.name}</span>
                <span className="cell cell-client">{formatClient(server.client)}</span>
                <span className="cell cell-command">{server.command ?? 'Not set'}</span>
                <span
                  className="cell cell-health health-cell"
                  title={
                    server.disabled
                      ? 'Server is disabled and can be re-enabled from this list.'
                      : health?.reason ?? 'Run health check to view reason'
                  }
                >
                  <span className={`health-dot ${healthClass}`} aria-label={healthLabel} />
                  <span>{healthLabel}</span>
                </span>

                <div className="cell cell-actions">
                  <div className="row-actions">
                    <button
                      type="button"
                      className="row-action"
                      onClick={() => handleToggleDisabled(server)}
                      disabled={Boolean(busyByServerKey[key])}
                    >
                      {server.disabled ? 'Enable' : 'Disable'}
                    </button>
                    <button
                      type="button"
                      className="row-action row-action-danger"
                      onClick={() => handleRemove(server)}
                      disabled={Boolean(busyByServerKey[key])}
                    >
                      Remove
                    </button>
                  </div>

                  {rowInlineError && <p className="row-inline-error">{rowInlineError.message}</p>}
                </div>
              </article>
            )
          })}
        </section>
      )}
    </main>
  )
}

export default App
