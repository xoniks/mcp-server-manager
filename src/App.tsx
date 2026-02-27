import { invoke } from '@tauri-apps/api/core'
import { useEffect, useMemo, useRef, useState } from 'react'
import './App.css'

type Client = 'claudeDesktop' | 'cursor' | 'codex'

type Server = {
  name: string
  client: Client
  managed: boolean
  command: string | null
  riskLevel?: 'low' | 'medium' | 'high' | string
  networkEnabled?: boolean
  filesystemScope?: 'none' | 'project' | 'full' | string
  policyViolationCount?: number
  policyMaxSeverity?: 'low' | 'medium' | 'high' | string
}

type ServerHealth = {
  name: string
  client: Client
  command: string | null
  status: 'healthy' | 'warning' | 'failed'
  reason: string
  failureType?:
    | 'sandboxShimMissing'
    | 'commandNotFound'
    | 'runtimeVersionMismatch'
    | 'portAlreadyInUse'
    | 'missingDependency'
    | 'missingEnvironmentVariable'
    | 'authenticationFailure'
    | 'jsonRpcHandshakeTimeout'
    | 'serverCrashOnStartup'
    | 'unknown'
    | string
  failureSummary?: string
  failureExplanation?: string
  suggestion?: string
  rawStderr?: string
}

type LifecycleServer = Server & {
  disabled: boolean
}

type SecurityFilter = 'total' | 'highRisk' | 'networkEnabled' | 'fullFilesystem' | 'policyViolations' | 'external'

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

type CapabilityProfile = {
  filesystem: {
    scope: 'none' | 'project' | 'full' | string
    paths: string[]
  }
  network: {
    enabled: boolean
    domains: string[]
  }
  processExec: boolean
  secrets: string[]
  dataSinks: string[]
  analysisConfidence: 'low' | 'medium' | 'high' | string
}

type RiskScore = {
  level: 'low' | 'medium' | 'high' | string
  reasons: string[]
}

type PolicyViolation = {
  ruleId: string
  title: string
  severity: 'low' | 'medium' | 'high' | string
  description: string
  recommendation: string
}

type PendingServerAssessment = {
  name: string
  client: Client
  command: string
  args: string[]
  approvalToken: string
  approvalExpiresAtUnix: number
  capabilities: CapabilityProfile
  riskScore: RiskScore
}

type PendingAddServer = {
  name: string
  client: Client
  command: string
  args: string[]
  assessment: PendingServerAssessment
}

type ServerEnvironmentDetails = {
  name: string
  client: Client
  managed: boolean
  policyViolations: PolicyViolation[]
  sandboxEnabled: boolean
  sandboxRestrictWorkingDir: string | null
  sandboxBlockNetwork: boolean
  sandboxCoverage: {
    level: 'full' | 'partial' | 'notAvailable' | string
    explanation: string
  }
  shimPath: string | null
  shimExists: boolean
  shimMissingWarning: string | null
  configuredEnvKeys: string[]
  configuredSecretKeys: string[]
  allowedEnvKeys: string[]
  runtimeEnvKeys: string[]
}

type ManagedConversionResult = {
  name: string
  client: Client
  managed: boolean
  installPath: string
  riskLevel: 'low' | 'medium' | 'high' | string
  analysisConfidence: 'low' | 'medium' | 'high' | string
  syncedClients: string[]
}

type DetailTab = 'overview' | 'environment' | 'health' | 'policies'

const EXTERNAL_NOTICE_DISMISS_KEY = 'mcpManager.externalNoticeDismissedSignature'

function formatClient(client: Client): string {
  if (client === 'claudeDesktop') {
    return 'Claude'
  }

  if (client === 'codex') {
    return 'Codex'
  }

  return 'Cursor'
}

function formatClientCode(client: string): string {
  if (client === 'claudeDesktop') {
    return 'Claude'
  }

  if (client === 'cursor') {
    return 'Cursor'
  }

  if (client === 'codex') {
    return 'Codex'
  }

  return client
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

function formatFailureTypeLabel(failureType?: string): string {
  if (!failureType) {
    return 'Unknown'
  }

  const labels: Record<string, string> = {
    sandboxShimMissing: 'Sandbox Shim Missing',
    commandNotFound: 'Command Not Found',
    runtimeVersionMismatch: 'Runtime Version Mismatch',
    portAlreadyInUse: 'Port In Use',
    missingDependency: 'Missing Dependency',
    missingEnvironmentVariable: 'Missing Env Variable',
    authenticationFailure: 'Authentication Failure',
    jsonRpcHandshakeTimeout: 'Handshake Timeout',
    serverCrashOnStartup: 'Startup Crash',
    unknown: 'Unknown',
  }

  return labels[failureType] ?? failureType
}

function parseArgsInput(input: string): string[] {
  const args: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null
  let escaped = false

  const flush = () => {
    const value = current.trim()
    if (value.length > 0) {
      args.push(value)
    }
    current = ''
  }

  for (const character of input) {
    if (escaped) {
      current += character
      escaped = false
      continue
    }

    if (character === '\\') {
      escaped = true
      continue
    }

    if (quote !== null) {
      if (character === quote) {
        quote = null
      } else {
        current += character
      }
      continue
    }

    if (character === '"' || character === "'") {
      quote = character
      continue
    }

    if (character === ',' || /\s/.test(character)) {
      flush()
      continue
    }

    current += character
  }

  if (escaped) {
    current += '\\'
  }

  flush()
  return args
}

function formatRiskLevel(level: string): string {
  if (level === 'high') {
    return 'HIGH RISK'
  }

  if (level === 'medium') {
    return 'MEDIUM RISK'
  }

  return 'LOW RISK'
}

function formatConfidence(confidence: string): string {
  if (confidence === 'high') {
    return 'High confidence'
  }

  if (confidence === 'medium') {
    return 'Medium confidence'
  }

  return 'Low confidence'
}

function formatSandboxCoverage(level: string): string {
  if (level === 'full') {
    return 'Full'
  }

  if (level === 'partial') {
    return 'Partial'
  }

  return 'Not Available'
}

function formatPolicySeverity(severity: string): string {
  if (severity === 'high') {
    return 'High'
  }

  if (severity === 'medium') {
    return 'Medium'
  }

  return 'Low'
}

function classifyEnvKeySensitivity(key: string): 'sensitive' | 'standard' {
  const upper = key.toUpperCase()
  const sensitiveMatchers = [
    /API[_-]?KEY/,
    /ACCESS[_-]?KEY/,
    /PRIVATE[_-]?KEY/,
    /CLIENT[_-]?SECRET/,
    /TOKEN/,
    /SECRET/,
    /PASSWORD|PASSWD|PASS/,
    /CREDENTIAL/,
    /AUTH/,
    /SESSION/,
    /COOKIE/,
  ]

  if (sensitiveMatchers.some((matcher) => matcher.test(upper))) {
    return 'sensitive'
  }

  return 'standard'
}

function isClient(value: unknown): value is Client {
  return value === 'claudeDesktop' || value === 'cursor' || value === 'codex'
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
  const [pendingAddServer, setPendingAddServer] = useState<PendingAddServer | null>(null)
  const [approvalBusy, setApprovalBusy] = useState(false)
  const [approvalError, setApprovalError] = useState<BackendError | null>(null)
  const [pendingConversionServer, setPendingConversionServer] = useState<LifecycleServer | null>(null)
  const [conversionBusy, setConversionBusy] = useState(false)
  const [conversionError, setConversionError] = useState<BackendError | null>(null)
  const [activeSecurityFilter, setActiveSecurityFilter] = useState<SecurityFilter | null>(null)
  const [selectedDetailServer, setSelectedDetailServer] = useState<LifecycleServer | null>(null)
  const [activeDetailTab, setActiveDetailTab] = useState<DetailTab>('environment')
  const [environmentDetails, setEnvironmentDetails] = useState<ServerEnvironmentDetails | null>(null)
  const [environmentLoading, setEnvironmentLoading] = useState(false)
  const [environmentError, setEnvironmentError] = useState<BackendError | null>(null)
  const [whitelistBusyByKey, setWhitelistBusyByKey] = useState<Record<string, boolean>>({})
  const [sandboxDraft, setSandboxDraft] = useState({
    enabled: false,
    restrictWorkingDir: '',
    blockNetwork: false,
  })
  const [sandboxConfigBusy, setSandboxConfigBusy] = useState(false)
  const [sandboxRegenerateBusy, setSandboxRegenerateBusy] = useState(false)
  const [addForm, setAddForm] = useState<AddServerForm>({
    name: '',
    command: '',
    args: '',
    client: 'claudeDesktop',
  })
  const [dismissedExternalNoticeSignature, setDismissedExternalNoticeSignature] = useState<string>(() => {
    if (typeof window === 'undefined') {
      return ''
    }

    return window.localStorage.getItem(EXTERNAL_NOTICE_DISMISS_KEY) ?? ''
  })
  const [resetManifestBusy, setResetManifestBusy] = useState(false)
  const [resetManifestError, setResetManifestError] = useState<BackendError | null>(null)
  const approvalDialogRef = useRef<HTMLDivElement | null>(null)
  const conversionDialogRef = useRef<HTMLDivElement | null>(null)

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

  const markWhitelistBusy = (key: string, busy: boolean) => {
    setWhitelistBusyByKey((previous) => {
      const next = { ...previous }
      if (busy) {
        next[key] = true
      } else {
        delete next[key]
      }
      return next
    })
  }

  const refreshInventory = async (): Promise<Server[]> => {
    const response = await invoke<InventoryResponse>('list_mcp_servers')
    const resultServers = Array.isArray(response.servers) ? response.servers : []
    const errors = normalizeBackendErrorArray(response.errors)
    const split = splitInventoryErrors(errors)
    const fatalGlobalError = split.formErrors.find((error) =>
      ['malformedJson', 'permissionDenied', 'io', 'state'].includes(error.code),
    )
    const activeKeys = new Set(resultServers.map((server) => serverKey(server)))

    setServers(resultServers)
    setInventoryFatalError(fatalGlobalError ?? null)
    if (!fatalGlobalError) {
      setResetManifestError(null)
    }
    setInventoryFormErrors(
      fatalGlobalError ? split.formErrors.filter((entry) => entry !== fatalGlobalError) : split.formErrors,
    )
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

    return resultServers
  }

  const loadEnvironmentDetails = async (server: Pick<Server, 'client' | 'name'>) => {
    setEnvironmentLoading(true)
    setEnvironmentError(null)
    setEnvironmentDetails(null)

    try {
      const details = await invoke<ServerEnvironmentDetails>('get_mcp_server_env_details', {
        client: server.client,
        name: server.name,
      })
      setEnvironmentDetails(details)
    } catch (error) {
      setEnvironmentDetails(null)
      setEnvironmentError(normalizeBackendError(error))
    } finally {
      setEnvironmentLoading(false)
    }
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
          [key]: {
            name: server.name,
            client: server.client,
            managed: server.managed,
            command: server.command,
            riskLevel: server.riskLevel,
            networkEnabled: server.networkEnabled,
            filesystemScope: server.filesystemScope,
            policyViolationCount: server.policyViolationCount,
            policyMaxSeverity: server.policyMaxSeverity,
          },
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

  const handleRescan = async (server: LifecycleServer) => {
    const key = serverKey(server)
    const identity = serverIdentity(server.client, server.name)
    markBusy(key, true)
    clearRowError(identity)
    setActionMessage(null)

    try {
      await invoke<string>('rescan_mcp_server', {
        client: server.client,
        name: server.name,
      })

      await refreshInventory()
      setActionMessage(`Rescanned '${server.name}'.`)
    } catch (rescanError) {
      const normalized = normalizeBackendError(rescanError)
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

  const handleOpenDetails = async (server: LifecycleServer) => {
    setSelectedDetailServer(server)
    setActiveDetailTab('environment')
    setWhitelistBusyByKey({})
    setSandboxConfigBusy(false)
    setSandboxRegenerateBusy(false)
    setPendingConversionServer(null)
    setConversionError(null)
    await loadEnvironmentDetails(server)
  }

  const handleCloseDetails = () => {
    setSelectedDetailServer(null)
    setEnvironmentDetails(null)
    setEnvironmentError(null)
    setWhitelistBusyByKey({})
    setSandboxConfigBusy(false)
    setSandboxRegenerateBusy(false)
    setSandboxDraft({
      enabled: false,
      restrictWorkingDir: '',
      blockNetwork: false,
    })
    setPendingConversionServer(null)
    setConversionError(null)
  }

  const handleWhitelistToggle = async (key: string, allowed: boolean) => {
    if (!selectedDetailServer) {
      return
    }

    const busyIdentity = `${selectedDetailServer.client}::${selectedDetailServer.name}::${key}`
    markWhitelistBusy(busyIdentity, true)
    setEnvironmentError(null)

    try {
      await invoke<string>('set_mcp_server_env_whitelist', {
        client: selectedDetailServer.client,
        name: selectedDetailServer.name,
        key,
        allowed,
      })

      await loadEnvironmentDetails(selectedDetailServer)
      setActionMessage(
        `${allowed ? 'Allowed' : 'Blocked'} '${key}' for sandbox pass-through on '${selectedDetailServer.name}'.`,
      )
    } catch (error) {
      setEnvironmentError(normalizeBackendError(error))
    } finally {
      markWhitelistBusy(busyIdentity, false)
    }
  }

  const handleSaveSandboxConfig = async () => {
    if (!selectedDetailServer) {
      return
    }

    const target = selectedDetailServer
    setSandboxConfigBusy(true)
    setEnvironmentError(null)
    setActionMessage(null)

    try {
      await invoke<string>('set_mcp_server_sandbox_config', {
        client: target.client,
        name: target.name,
        enabled: sandboxDraft.enabled,
        restrictWorkingDir:
          sandboxDraft.restrictWorkingDir.trim().length > 0 ? sandboxDraft.restrictWorkingDir.trim() : null,
        blockNetwork: sandboxDraft.blockNetwork,
      })

      await refreshInventory()
      await loadEnvironmentDetails(target)
      setActionMessage(`Updated sandbox settings for '${target.name}'.`)
    } catch (error) {
      setEnvironmentError(normalizeBackendError(error))
    } finally {
      setSandboxConfigBusy(false)
    }
  }

  const handleRegenerateSandboxShim = async () => {
    if (!selectedDetailServer) {
      return
    }

    const target = selectedDetailServer
    setSandboxRegenerateBusy(true)
    setEnvironmentError(null)
    setActionMessage(null)

    try {
      await invoke<string>('regenerate_mcp_server_sandbox_shim', {
        client: target.client,
        name: target.name,
      })

      await refreshInventory()
      await loadEnvironmentDetails(target)
      setActionMessage(`Regenerated sandbox shim for '${target.name}'.`)
    } catch (error) {
      setEnvironmentError(normalizeBackendError(error))
    } finally {
      setSandboxRegenerateBusy(false)
    }
  }

  const handleAddServer = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setAdding(true)
    setFormError(null)
    setActionMessage(null)
    setApprovalError(null)

    const name = addForm.name.trim()
    const command = addForm.command.trim()
    const args = parseArgsInput(addForm.args)

    try {
      const assessment = await invoke<PendingServerAssessment>('preview_add_mcp_server', {
        client: addForm.client,
        name,
        command,
        args,
      })

      setPendingAddServer({
        name,
        client: addForm.client,
        command,
        args,
        assessment,
      })
    } catch (addError) {
      setFormError(normalizeBackendError(addError))
    } finally {
      setAdding(false)
    }
  }

  const handleCancelPendingAdd = () => {
    if (approvalBusy) {
      return
    }

    setPendingAddServer(null)
    setApprovalError(null)
  }

  const handleApprovePendingAdd = async () => {
    if (!pendingAddServer) {
      return
    }

    setApprovalBusy(true)
    setApprovalError(null)
    setFormError(null)
    setActionMessage(null)

    try {
      await invoke<string>('add_mcp_server', {
        client: pendingAddServer.client,
        name: pendingAddServer.name,
        command: pendingAddServer.command,
        args: pendingAddServer.args,
        approvedAt: new Date().toISOString(),
        approvedBy: 'user',
        approvalToken: pendingAddServer.assessment.approvalToken,
      })

      setPendingAddServer(null)
      setAddForm((previous) => ({ ...previous, name: '', command: '', args: '' }))
      await refreshInventory()
      setActionMessage(`Added '${pendingAddServer.name}'.`)
    } catch (approveError) {
      setApprovalError(normalizeBackendError(approveError))
    } finally {
      setApprovalBusy(false)
    }
  }

  const handleRequestManagedConversion = () => {
    if (!selectedDetailServer || selectedDetailServer.managed) {
      return
    }

    setPendingConversionServer(selectedDetailServer)
    setConversionError(null)
  }

  const handleCancelPendingConversion = () => {
    if (conversionBusy) {
      return
    }

    setPendingConversionServer(null)
    setConversionError(null)
  }

  const handleApprovePendingConversion = async () => {
    if (!pendingConversionServer) {
      return
    }

    const targetServer = pendingConversionServer
    setConversionBusy(true)
    setConversionError(null)
    setActionMessage(null)

    try {
      const result = await invoke<ManagedConversionResult>('convert_mcp_server_to_managed', {
        client: targetServer.client,
        name: targetServer.name,
      })

      const refreshedServers = await refreshInventory()
      const refreshedServer = refreshedServers.find(
        (server) => server.client === targetServer.client && server.name === targetServer.name,
      )

      if (refreshedServer) {
        const refreshedLifecycleServer: LifecycleServer = {
          ...refreshedServer,
          disabled: false,
        }
        setSelectedDetailServer(refreshedLifecycleServer)
        await loadEnvironmentDetails(refreshedLifecycleServer)
      }

      setPendingConversionServer(null)
      const syncedClientsLabel =
        result.syncedClients.length > 0
          ? result.syncedClients.map((entry) => formatClientCode(entry)).join(', ')
          : 'none'
      setActionMessage(
        `Converted '${result.name}' to managed. Risk: ${result.riskLevel}. Confidence: ${formatConfidence(
          result.analysisConfidence,
        )}. Synced client configs: ${syncedClientsLabel}.`,
      )
    } catch (error) {
      setConversionError(normalizeBackendError(error))
    } finally {
      setConversionBusy(false)
    }
  }

  useEffect(() => {
    if (!pendingAddServer) {
      return
    }

    approvalDialogRef.current?.focus()
  }, [pendingAddServer])

  useEffect(() => {
    if (!pendingConversionServer) {
      return
    }

    conversionDialogRef.current?.focus()
  }, [pendingConversionServer])

  useEffect(() => {
    if (!environmentDetails) {
      return
    }

    setSandboxDraft({
      enabled: environmentDetails.sandboxEnabled,
      restrictWorkingDir: environmentDetails.sandboxRestrictWorkingDir ?? '',
      blockNetwork: environmentDetails.sandboxBlockNetwork,
    })
  }, [environmentDetails])

  const handleApprovalDialogKeyDown = (event: React.KeyboardEvent<HTMLElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault()
      handleCancelPendingAdd()
      return
    }

    if (event.key !== 'Tab') {
      return
    }

    const dialog = approvalDialogRef.current
    if (!dialog) {
      return
    }

    const focusableElements = Array.from(
      dialog.querySelectorAll<HTMLElement>(
        'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    )

    if (focusableElements.length === 0) {
      return
    }

    const firstElement = focusableElements[0]
    const lastElement = focusableElements[focusableElements.length - 1]
    const activeElement = document.activeElement

    if (event.shiftKey && activeElement === firstElement) {
      event.preventDefault()
      lastElement.focus()
      return
    }

    if (!event.shiftKey && activeElement === lastElement) {
      event.preventDefault()
      firstElement.focus()
    }
  }

  const handleConversionDialogKeyDown = (event: React.KeyboardEvent<HTMLElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault()
      handleCancelPendingConversion()
    }
  }

  const configuredSecretRows = useMemo(() => {
    if (!environmentDetails) {
      return []
    }

    const configuredEnvSet = new Set(environmentDetails.configuredEnvKeys)
    const secretKeySet = new Set([
      ...environmentDetails.configuredEnvKeys,
      ...environmentDetails.configuredSecretKeys,
    ])

    return Array.from(secretKeySet)
      .sort()
      .map((key) => ({
        key,
        sensitivity: classifyEnvKeySensitivity(key),
        configured: configuredEnvSet.has(key),
      }))
  }, [environmentDetails])

  const allowedEnvKeySet = useMemo(() => {
    return new Set(environmentDetails?.allowedEnvKeys ?? [])
  }, [environmentDetails])

  const selectedServerHealth = useMemo(() => {
    if (!selectedDetailServer) {
      return null
    }

    return healthByServerKey[serverKey(selectedDetailServer)] ?? null
  }, [selectedDetailServer, healthByServerKey])

  const selectedServerManaged = environmentDetails?.managed ?? selectedDetailServer?.managed ?? true
  const sandboxCoverageLevel = environmentDetails?.sandboxCoverage.level ?? 'notAvailable'
  const sandboxCoverageClass =
    sandboxCoverageLevel === 'full'
      ? 'sandbox-coverage-full'
      : sandboxCoverageLevel === 'partial'
        ? 'sandbox-coverage-partial'
        : 'sandbox-coverage-not-available'
  const sandboxEnableUnavailable = sandboxCoverageLevel === 'notAvailable' && !sandboxDraft.enabled
  const sandboxConfigDirty = environmentDetails
    ? sandboxDraft.enabled !== environmentDetails.sandboxEnabled ||
      sandboxDraft.blockNetwork !== environmentDetails.sandboxBlockNetwork ||
      sandboxDraft.restrictWorkingDir.trim() !== (environmentDetails.sandboxRestrictWorkingDir ?? '')
    : false
  const externalServerIdentities = useMemo(() => {
    return lifecycleRows
      .filter((server) => !server.managed)
      .map((server) => `${server.client}::${server.name}`)
      .sort()
  }, [lifecycleRows])
  const externalServerCount = externalServerIdentities.length
  const externalNoticeSignature = externalServerIdentities.join('|')
  const showExternalStartupNotice =
    externalServerCount > 0 && externalNoticeSignature !== dismissedExternalNoticeSignature
  const hasRows = lifecycleRows.length > 0
  const securitySummary = useMemo(() => {
    let highRisk = 0
    let networkEnabled = 0
    let fullFilesystem = 0
    let policyViolations = 0
    let policyViolationServers = 0

    for (const server of lifecycleRows) {
      if (server.riskLevel === 'high') {
        highRisk += 1
      }

      if (server.networkEnabled === true) {
        networkEnabled += 1
      }

      if (server.filesystemScope === 'full') {
        fullFilesystem += 1
      }

      if ((server.policyViolationCount ?? 0) > 0) {
        policyViolationServers += 1
      }
      policyViolations += server.policyViolationCount ?? 0
    }

    return {
      total: lifecycleRows.length,
      highRisk,
      networkEnabled,
      fullFilesystem,
      policyViolations,
      policyViolationServers,
    }
  }, [lifecycleRows])

  const visibleRows = useMemo(() => {
    if (!activeSecurityFilter || activeSecurityFilter === 'total') {
      return lifecycleRows
    }

    if (activeSecurityFilter === 'highRisk') {
      return lifecycleRows.filter((server) => server.riskLevel === 'high')
    }

    if (activeSecurityFilter === 'networkEnabled') {
      return lifecycleRows.filter((server) => server.networkEnabled === true)
    }

    if (activeSecurityFilter === 'external') {
      return lifecycleRows.filter((server) => !server.managed)
    }

    if (activeSecurityFilter === 'policyViolations') {
      return lifecycleRows.filter((server) => (server.policyViolationCount ?? 0) > 0)
    }

    return lifecycleRows.filter((server) => server.filesystemScope === 'full')
  }, [lifecycleRows, activeSecurityFilter])

  const hasVisibleRows = visibleRows.length > 0
  const pendingRiskClass =
    pendingAddServer?.assessment.riskScore.level === 'high'
      ? 'risk-banner-high'
      : pendingAddServer?.assessment.riskScore.level === 'medium'
        ? 'risk-banner-medium'
        : 'risk-banner-low'
  const pendingConfidence = pendingAddServer?.assessment.capabilities.analysisConfidence ?? 'low'

  const toggleSecurityFilter = (filter: SecurityFilter) => {
    setActiveSecurityFilter((previous) => (previous === filter ? null : filter))
  }

  const handleDismissExternalNotice = () => {
    setDismissedExternalNoticeSignature(externalNoticeSignature)
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(EXTERNAL_NOTICE_DISMISS_KEY, externalNoticeSignature)
    }
  }

  const handleOpenExternalFilter = () => {
    setActiveSecurityFilter('external')
  }

  const handleResetManifest = async () => {
    const confirmationMessage =
      'Reset manifest now? This rebuilds from current client config files and can discard managed metadata, approvals, and sandbox settings.'
    if (typeof window !== 'undefined' && !window.confirm(confirmationMessage)) {
      return
    }

    setResetManifestBusy(true)
    setResetManifestError(null)
    setActionMessage(null)

    try {
      const message = await invoke<string>('reset_mcp_manifest')
      await refreshInventory()
      setActiveSecurityFilter(null)
      setActionMessage(message)
    } catch (error) {
      setResetManifestError(normalizeBackendError(error))
    } finally {
      setResetManifestBusy(false)
    }
  }

  useEffect(() => {
    if (activeSecurityFilter === 'external' && externalServerCount === 0) {
      setActiveSecurityFilter(null)
    }
  }, [activeSecurityFilter, externalServerCount])

  return (
    <main className="inventory-page">
      <header className="inventory-header">
        <h1>MCP Server Manager</h1>
        <p>Unified dashboard for inventory, lifecycle, and health checks across Claude Desktop, Cursor, and Codex.</p>
        <button
          type="button"
          className="run-health-button"
          onClick={runHealthCheck}
          disabled={loading || Boolean(inventoryFatalError) || servers.length === 0 || checkingHealth}
        >
          {checkingHealth ? 'Running Health Check...' : 'Run Health Check'}
        </button>
      </header>

      <section className="summary-strip" aria-label="Security posture summary">
        <button
          type="button"
          className={`summary-card summary-card-button ${activeSecurityFilter === 'total' ? 'summary-card-active' : ''}`}
          onClick={() => toggleSecurityFilter('total')}
        >
          <span className="summary-label">Total Servers</span>
          <strong className="summary-value">{securitySummary.total}</strong>
          <span className="summary-note">Click to view all servers</span>
        </button>
        <button
          type="button"
          className={`summary-card summary-card-button ${activeSecurityFilter === 'highRisk' ? 'summary-card-active' : ''}`}
          onClick={() => toggleSecurityFilter('highRisk')}
        >
          <span className="summary-label">High Risk</span>
          <strong className="summary-value">{securitySummary.highRisk}</strong>
          <span className="summary-note">riskScore.level = high</span>
        </button>
        <button
          type="button"
          className={`summary-card summary-card-button ${activeSecurityFilter === 'networkEnabled' ? 'summary-card-active' : ''}`}
          onClick={() => toggleSecurityFilter('networkEnabled')}
        >
          <span className="summary-label">Network Enabled</span>
          <strong className="summary-value">{securitySummary.networkEnabled}</strong>
          <span className="summary-note">capabilities.network.enabled</span>
        </button>
        <button
          type="button"
          className={`summary-card summary-card-button ${activeSecurityFilter === 'fullFilesystem' ? 'summary-card-active' : ''}`}
          onClick={() => toggleSecurityFilter('fullFilesystem')}
        >
          <span className="summary-label">Full Filesystem</span>
          <strong className="summary-value">{securitySummary.fullFilesystem}</strong>
          <span className="summary-note">capabilities.filesystem.scope = full</span>
        </button>
        <button
          type="button"
          className={`summary-card summary-card-button ${activeSecurityFilter === 'policyViolations' ? 'summary-card-active' : ''}`}
          onClick={() => toggleSecurityFilter('policyViolations')}
        >
          <span className="summary-label">Policy Violations</span>
          <strong className="summary-value">{securitySummary.policyViolations}</strong>
          <span className="summary-note">{securitySummary.policyViolationServers} servers impacted</span>
        </button>
      </section>

      {showExternalStartupNotice && (
        <section className="startup-notice startup-notice-warning" role="status" aria-live="polite">
          <div>
            <strong>
              {externalServerCount} external {externalServerCount === 1 ? 'server is' : 'servers are'} unverified.
            </strong>
            <p>
              External servers were discovered from client configs and use reduced static-analysis confidence until you
              convert them to managed.
            </p>
          </div>
          <div className="startup-notice-actions">
            <button type="button" className="row-action" onClick={handleOpenExternalFilter}>
              View External Servers
            </button>
            <button type="button" className="row-action" onClick={handleDismissExternalNotice}>
              Dismiss
            </button>
          </div>
        </section>
      )}

      {!inventoryFatalError && (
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
                <option value="codex">Codex</option>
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
              {adding ? 'Analyzing...' : 'Review & Install'}
            </button>
          </form>

          <p className="add-server-hint">Args support spaces, commas, and quoted values.</p>

          {formError && <p className="inline-error">{formError.message}</p>}
          {inventoryFormErrors.length > 0 && (
            <ul className="inline-error-list">
              {inventoryFormErrors.map((entry, index) => (
                <li key={`${entry.code}-${entry.path ?? 'no-path'}-${index}`}>{entry.message}</li>
              ))}
            </ul>
          )}
        </section>
      )}

      {loading && <p className="status">Loading servers...</p>}
      {inventoryFatalError && <p className="status status-error">{inventoryFatalError.message}</p>}
      {inventoryFatalError?.code === 'malformedJson' && (
        <section className="manifest-recovery-panel" aria-live="polite">
          <h2>Manifest Recovery</h2>
          <p>
            The manifest JSON is corrupted and could not be parsed. You can rebuild it from discovered client config
            files.
          </p>
          <p className="manifest-recovery-warning">
            Warning: reset can cause data loss for managed metadata, approvals, and sandbox settings.
          </p>
          <button
            type="button"
            className="row-action row-action-danger"
            onClick={() => void handleResetManifest()}
            disabled={resetManifestBusy}
          >
            {resetManifestBusy ? 'Resetting Manifest...' : 'Reset Manifest'}
          </button>
          {resetManifestError && <p className="inline-error">{resetManifestError.message}</p>}
        </section>
      )}
      {healthError && <p className="status status-error">{healthError.message}</p>}
      {actionMessage && <p className="status status-success">{actionMessage}</p>}

      {!loading && !inventoryFatalError && !hasRows && (
        <div className="empty-state">
          <p className="status">No MCP servers found in known config paths.</p>
          <p className="status-hint" style={{ textAlign: 'center', opacity: 0.8 }}>Get started by using the Add Server form above to configure your first MCP server!</p>
        </div>
      )}

      {!loading && !inventoryFatalError && hasRows && !hasVisibleRows && (
        <p className="status">No servers match the selected security filter.</p>
      )}

      {!loading && !inventoryFatalError && hasVisibleRows && (
        <section className="server-list" aria-label="Discovered MCP servers">
          <div className="server-list-head">
            <span>Name</span>
            <span>Client</span>
            <span>Command</span>
            <span>Ownership</span>
            <span>Health</span>
            <span>Actions</span>
          </div>

          {visibleRows.map((server) => {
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
                <span className="cell cell-name">
                  <span>{server.name}</span>
                  {(server.policyViolationCount ?? 0) > 0 && (
                    <span
                      className={`policy-violation-icon policy-violation-${server.policyMaxSeverity ?? 'medium'}`}
                      title={`Policy violations: ${server.policyViolationCount ?? 0}`}
                      aria-label={`Policy violations: ${server.policyViolationCount ?? 0}`}
                    >
                      !
                    </span>
                  )}
                </span>
                <span className="cell cell-client">{formatClient(server.client)}</span>
                <span className="cell cell-command">{server.command ?? 'Not set'}</span>
                <span
                  className={`cell cell-ownership ownership-pill ${
                    server.managed ? 'ownership-pill-managed' : 'ownership-pill-external'
                  }`}
                  title={
                    server.managed
                      ? 'Managed: installed and controlled by MCP Server Manager.'
                      : 'External: discovered in client config. Analysis confidence is reduced until conversion to managed.'
                  }
                >
                  {server.managed ? 'Managed' : 'External'}
                </span>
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
                      onClick={() => void handleOpenDetails(server)}
                      disabled={Boolean(busyByServerKey[key])}
                    >
                      Details
                    </button>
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
                      className="row-action"
                      onClick={() => handleRescan(server)}
                      disabled={Boolean(busyByServerKey[key])}
                    >
                      Rescan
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

      {selectedDetailServer && (
        <section className="server-detail-panel" aria-label="Server detail panel">
          <header className="server-detail-header">
            <div>
              <h2>Server Details</h2>
              <p>
                <strong>{selectedDetailServer.name}</strong> · {formatClient(selectedDetailServer.client)}
              </p>
            </div>
            <button type="button" className="row-action" onClick={handleCloseDetails}>
              Close
            </button>
          </header>

          {!selectedServerManaged && (
            <section className="external-detail-banner" role="status">
              <p>
                This server is external and unverified. Static capability analysis is less certain until the server is
                converted to managed control.
              </p>
              <button
                type="button"
                className="row-action"
                onClick={handleRequestManagedConversion}
                disabled={conversionBusy}
              >
                Convert to Managed
              </button>
            </section>
          )}

          <div className="detail-tab-list" role="tablist" aria-label="Server detail tabs">
            <button
              id="server-detail-tab-overview"
              type="button"
              role="tab"
              aria-controls="server-detail-panel-overview"
              aria-selected={activeDetailTab === 'overview'}
              className={`detail-tab ${activeDetailTab === 'overview' ? 'detail-tab-active' : ''}`}
              onClick={() => setActiveDetailTab('overview')}
            >
              Overview
            </button>
            <button
              id="server-detail-tab-environment"
              type="button"
              role="tab"
              aria-controls="server-detail-panel-environment"
              aria-selected={activeDetailTab === 'environment'}
              className={`detail-tab ${activeDetailTab === 'environment' ? 'detail-tab-active' : ''}`}
              onClick={() => setActiveDetailTab('environment')}
            >
              Environment
            </button>
            <button
              id="server-detail-tab-health"
              type="button"
              role="tab"
              aria-controls="server-detail-panel-health"
              aria-selected={activeDetailTab === 'health'}
              className={`detail-tab ${activeDetailTab === 'health' ? 'detail-tab-active' : ''}`}
              onClick={() => setActiveDetailTab('health')}
            >
              Health
            </button>
            <button
              id="server-detail-tab-policies"
              type="button"
              role="tab"
              aria-controls="server-detail-panel-policies"
              aria-selected={activeDetailTab === 'policies'}
              className={`detail-tab ${activeDetailTab === 'policies' ? 'detail-tab-active' : ''}`}
              onClick={() => setActiveDetailTab('policies')}
            >
              Policies
            </button>
          </div>

          {environmentLoading && <p className="status">Loading server details...</p>}
          {environmentError && <p className="status status-error">{environmentError.message}</p>}

          {!environmentLoading && !environmentError && activeDetailTab === 'overview' && (
            <section
              id="server-detail-panel-overview"
              role="tabpanel"
              aria-labelledby="server-detail-tab-overview"
              className="detail-tab-panel"
            >
              <dl className="detail-overview-grid">
                <div>
                  <dt>Status</dt>
                  <dd>{selectedDetailServer.disabled ? 'Disabled' : 'Enabled'}</dd>
                </div>
                <div>
                  <dt>Risk</dt>
                  <dd>{selectedDetailServer.riskLevel ?? 'unknown'}</dd>
                </div>
                <div>
                  <dt>Policy Violations</dt>
                  <dd>{environmentDetails?.policyViolations.length ?? 0}</dd>
                </div>
                <div>
                  <dt>Ownership</dt>
                  <dd>{selectedServerManaged ? 'Managed' : 'External'}</dd>
                </div>
                <div>
                  <dt>Command</dt>
                  <dd>{selectedDetailServer.command ?? 'Not set'}</dd>
                </div>
                <div>
                  <dt>Sandbox</dt>
                  <dd>{environmentDetails?.sandboxEnabled ? 'Enabled' : 'Disabled'}</dd>
                </div>
                <div>
                  <dt>Configured Env Keys</dt>
                  <dd>{environmentDetails?.configuredEnvKeys.length ?? 0}</dd>
                </div>
                <div>
                  <dt>Runtime Env Keys</dt>
                  <dd>{environmentDetails?.runtimeEnvKeys.length ?? 0}</dd>
                </div>
              </dl>
            </section>
          )}

          {!environmentLoading && !environmentError && activeDetailTab === 'environment' && environmentDetails && (
            <section
              id="server-detail-panel-environment"
              role="tabpanel"
              aria-labelledby="server-detail-tab-environment"
              className="detail-tab-panel"
            >
              <p className="env-values-note">
                Environment variable values are never stored or displayed in this manager.
              </p>

              <article className="env-section env-section-sandbox">
                <h3>Sandbox Mode</h3>
                <p className="env-section-note">
                  Sandbox shim enforces env key filtering, optional working-directory restriction, and optional
                  proxy-based network blocking.
                </p>
                <p className={`sandbox-coverage-chip ${sandboxCoverageClass}`}>
                  Coverage: {formatSandboxCoverage(sandboxCoverageLevel)}
                </p>
                <p className="env-section-note">{environmentDetails.sandboxCoverage.explanation}</p>
                {sandboxCoverageLevel === 'partial' && (
                  <p className="sandbox-partial-note">
                    Partial coverage means port binding or subprocess behavior may bypass parts of shim enforcement.
                  </p>
                )}
                {!environmentDetails.managed && (
                  <p className="env-empty">Sandbox mode can only be configured for managed servers.</p>
                )}
                {sandboxEnableUnavailable && (
                  <p className="env-empty">Sandbox mode is not available for this binary/direct runtime.</p>
                )}

                <label className="sandbox-config-row">
                  <input
                    type="checkbox"
                    checked={sandboxDraft.enabled}
                    onChange={(event) =>
                      setSandboxDraft((previous) => ({ ...previous, enabled: event.target.checked }))
                    }
                    disabled={sandboxConfigBusy || !environmentDetails.managed || sandboxEnableUnavailable}
                  />
                  <span>Enable sandbox mode</span>
                </label>

                <label className="sandbox-config-field">
                  <span>Restrict Working Directory (optional)</span>
                  <input
                    type="text"
                    value={sandboxDraft.restrictWorkingDir}
                    onChange={(event) =>
                      setSandboxDraft((previous) => ({ ...previous, restrictWorkingDir: event.target.value }))
                    }
                    placeholder="e.g. ~/projects/my-safe-dir"
                    disabled={sandboxConfigBusy || !environmentDetails.managed || !sandboxDraft.enabled}
                  />
                </label>

                <label className="sandbox-config-row">
                  <input
                    type="checkbox"
                    checked={sandboxDraft.blockNetwork}
                    onChange={(event) =>
                      setSandboxDraft((previous) => ({ ...previous, blockNetwork: event.target.checked }))
                    }
                    disabled={sandboxConfigBusy || !environmentDetails.managed || !sandboxDraft.enabled}
                  />
                  <span>Block outbound network with proxy environment overrides</span>
                </label>

                <button
                  type="button"
                  className="row-action"
                  onClick={() => void handleSaveSandboxConfig()}
                  disabled={sandboxConfigBusy || !sandboxConfigDirty || !environmentDetails.managed}
                >
                  {sandboxConfigBusy ? 'Saving...' : 'Save Sandbox Settings'}
                </button>

                {environmentDetails.sandboxEnabled && environmentDetails.shimPath && (
                  <p className="sandbox-shim-path">
                    Shim path: <code>{environmentDetails.shimPath}</code> ({environmentDetails.shimExists ? 'present' : 'missing'})
                  </p>
                )}

                {environmentDetails.shimMissingWarning && (
                  <article className="sandbox-warning">
                    <p>{environmentDetails.shimMissingWarning}</p>
                    <button
                      type="button"
                      className="row-action"
                      onClick={() => void handleRegenerateSandboxShim()}
                      disabled={sandboxRegenerateBusy}
                    >
                      {sandboxRegenerateBusy ? 'Regenerating...' : 'Regenerate Shim'}
                    </button>
                  </article>
                )}
              </article>

              <article className="env-section">
                <h3>Configured Secrets</h3>
                {configuredSecretRows.length === 0 && (
                  <p className="env-empty">No environment keys or detected secret keys are configured for this server.</p>
                )}
                {configuredSecretRows.length > 0 && (
                  <ul className="env-key-list">
                    {configuredSecretRows.map((entry) => (
                      <li key={entry.key}>
                        <span className="env-key-name">{entry.key}</span>
                        <span
                          className={`env-sensitivity ${
                            entry.sensitivity === 'sensitive' ? 'env-sensitivity-sensitive' : 'env-sensitivity-standard'
                          }`}
                        >
                          {entry.sensitivity === 'sensitive' ? 'Sensitive' : 'Standard'}
                        </span>
                        <span className="env-masked-value">
                          {entry.configured ? '******** (masked)' : 'Not configured (masked)'}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </article>

              <article className="env-section">
                <h3>Runtime Environment</h3>
                <p className="env-section-note">
                  Keys shown below are the keys that will be passed through to the server process.
                </p>
                {environmentDetails.runtimeEnvKeys.length === 0 && (
                  <p className="env-empty">No environment keys will be passed through.</p>
                )}
                {environmentDetails.runtimeEnvKeys.length > 0 && (
                  <ul className="env-runtime-list">
                    {environmentDetails.runtimeEnvKeys.map((key) => (
                      <li key={key}>
                        <code>{key}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </article>

              {environmentDetails.sandboxEnabled && (
                <article className="env-section">
                  <h3>Sandbox Env Whitelist</h3>
                  <p className="env-section-note">
                    Toggle which configured env keys may pass through while sandbox is enabled. Changes save to the
                    manifest immediately.
                  </p>
                  {environmentDetails.configuredEnvKeys.length === 0 && (
                    <p className="env-empty">No configured env keys are available to whitelist.</p>
                  )}
                  {environmentDetails.configuredEnvKeys.length > 0 && (
                    <ul className="env-whitelist-list">
                      {environmentDetails.configuredEnvKeys.map((key) => {
                        const keyIdentity = `${selectedDetailServer.client}::${selectedDetailServer.name}::${key}`
                        const isBusy = Boolean(whitelistBusyByKey[keyIdentity])
                        const checked = allowedEnvKeySet.has(key)
                        return (
                          <li key={key}>
                            <label className="env-whitelist-row">
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(event) => void handleWhitelistToggle(key, event.target.checked)}
                                disabled={isBusy}
                              />
                              <span className="env-key-name">{key}</span>
                            </label>
                            <span className="env-whitelist-state">
                              {isBusy ? 'Saving...' : checked ? 'Allowed' : 'Blocked'}
                            </span>
                          </li>
                        )
                      })}
                    </ul>
                  )}
                </article>
              )}
            </section>
          )}

          {activeDetailTab === 'health' && (
            <section
              id="server-detail-panel-health"
              role="tabpanel"
              aria-labelledby="server-detail-tab-health"
              className="detail-tab-panel"
            >
              {!selectedServerHealth && (
                <p className="env-empty">
                  No health result yet for this server. Run Health Check to capture diagnostics.
                </p>
              )}

              {selectedServerHealth?.status === 'healthy' && (
                <article className="health-detail-card">
                  <h3>Healthy</h3>
                  <p>{selectedServerHealth.reason}</p>
                </article>
              )}

              {selectedServerHealth?.status === 'warning' && (
                <article className="health-detail-card">
                  <h3>Warning</h3>
                  <p>{selectedServerHealth.reason}</p>
                </article>
              )}

              {selectedServerHealth?.status === 'failed' && (
                <article className="health-detail-card health-detail-card-failed">
                  <div className="health-failure-head">
                    <span className="health-failure-badge">
                      {formatFailureTypeLabel(selectedServerHealth.failureType)}
                    </span>
                    <strong>{selectedServerHealth.failureSummary ?? selectedServerHealth.reason}</strong>
                  </div>

                  <p className="health-detail-explanation">
                    {selectedServerHealth.failureExplanation ?? selectedServerHealth.reason}
                  </p>

                  <p className="health-detail-suggestion">
                    <strong>Suggestion:</strong>{' '}
                    {selectedServerHealth.suggestion ??
                      'Review diagnostics and adjust server configuration before retrying.'}
                  </p>

                  <details className="health-raw-stderr">
                    <summary>Raw stderr</summary>
                    <pre>{selectedServerHealth.rawStderr ?? 'No stderr captured.'}</pre>
                  </details>
                </article>
              )}
            </section>
          )}

          {activeDetailTab === 'policies' && (
            <section
              id="server-detail-panel-policies"
              role="tabpanel"
              aria-labelledby="server-detail-tab-policies"
              className="detail-tab-panel"
            >
              {!environmentDetails && (
                <p className="env-empty">Policy results are unavailable while server details are loading.</p>
              )}

              {environmentDetails && environmentDetails.policyViolations.length === 0 && (
                <p className="env-empty">No policy violations detected for this server.</p>
              )}

              {environmentDetails && environmentDetails.policyViolations.length > 0 && (
                <ul className="policy-violation-list">
                  {environmentDetails.policyViolations.map((violation) => {
                    const severityClass =
                      violation.severity === 'high'
                        ? 'policy-severity-high'
                        : violation.severity === 'medium'
                          ? 'policy-severity-medium'
                          : 'policy-severity-low'

                    return (
                      <li key={violation.ruleId}>
                        <div className="policy-violation-head">
                          <strong>{violation.title}</strong>
                          <span className={`policy-severity-pill ${severityClass}`}>
                            {formatPolicySeverity(violation.severity)}
                          </span>
                        </div>
                        <p className="policy-rule-id">Rule: {violation.ruleId}</p>
                        <p>{violation.description}</p>
                        <p>
                          <strong>Recommendation:</strong> {violation.recommendation}
                        </p>
                      </li>
                    )
                  })}
                </ul>
              )}
            </section>
          )}
        </section>
      )}

      {pendingAddServer && (
        <div className="approval-modal-overlay" role="presentation">
          <section
            className="approval-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="approval-modal-title"
            aria-describedby="approval-modal-description"
            tabIndex={-1}
            ref={approvalDialogRef}
            onKeyDown={handleApprovalDialogKeyDown}
          >
            <header className="approval-modal-header">
              <h2 id="approval-modal-title">Review Server Permissions</h2>
              <p id="approval-modal-description">
                Review detected capabilities before installing <strong>{pendingAddServer.name}</strong>.
              </p>
            </header>

            <section className={`risk-banner ${pendingRiskClass}`}>
              <span className="risk-banner-label">
                {formatRiskLevel(pendingAddServer.assessment.riskScore.level)}
              </span>
            </section>

            <section className="approval-section">
              <h3>Capabilities</h3>
              <ul className="approval-list">
                <li>
                  <strong>Filesystem:</strong> {pendingAddServer.assessment.capabilities.filesystem.scope}
                  {pendingAddServer.assessment.capabilities.filesystem.paths.length > 0 && (
                    <> ({pendingAddServer.assessment.capabilities.filesystem.paths.join(', ')})</>
                  )}
                </li>
                <li>
                  <strong>Network:</strong>{' '}
                  {pendingAddServer.assessment.capabilities.network.enabled ? 'enabled' : 'disabled'}
                  {pendingAddServer.assessment.capabilities.network.domains.length > 0 && (
                    <> ({pendingAddServer.assessment.capabilities.network.domains.join(', ')})</>
                  )}
                </li>
                <li>
                  <strong>Process Execution:</strong>{' '}
                  {pendingAddServer.assessment.capabilities.processExec ? 'enabled' : 'disabled'}
                </li>
                <li>
                  <strong>Secrets:</strong>{' '}
                  {pendingAddServer.assessment.capabilities.secrets.length > 0
                    ? pendingAddServer.assessment.capabilities.secrets.join(', ')
                    : 'none detected'}
                </li>
                <li>
                  <strong>Data Sinks:</strong>{' '}
                  {pendingAddServer.assessment.capabilities.dataSinks.length > 0
                    ? pendingAddServer.assessment.capabilities.dataSinks.join(', ')
                    : 'none detected'}
                </li>
              </ul>
            </section>

            <section className="approval-section">
              <h3>Risk Reasons</h3>
              <ul className="approval-list">
                {pendingAddServer.assessment.riskScore.reasons.map((reason, index) => (
                  <li key={`${reason}-${index}`}>{reason}</li>
                ))}
              </ul>
            </section>

            <section className="approval-section">
              <h3>
                Analysis Confidence{' '}
                <span
                  className="confidence-help"
                  role="img"
                  tabIndex={0}
                  aria-label="Confidence indicates how certain static analysis is based on known package defaults and managed provenance. It does not prove runtime behavior."
                  title="Confidence indicates how certain static analysis is based on known package defaults and managed provenance. It does not prove runtime behavior."
                >
                  ?
                </span>
              </h3>
              <p className="approval-confidence">{formatConfidence(pendingConfidence)}</p>
              {pendingConfidence === 'low' && (
                <p className="approval-warning">
                  Low confidence: this appears to be an external or unknown server, so capabilities are inferred with
                  limited certainty.
                </p>
              )}
            </section>

            {approvalError && <p className="inline-error approval-inline-error">{approvalError.message}</p>}

            <footer className="approval-actions">
              <button type="button" className="row-action" onClick={handleCancelPendingAdd} disabled={approvalBusy}>
                Cancel
              </button>
              <button
                type="button"
                className="add-server-button approval-confirm"
                onClick={handleApprovePendingAdd}
                disabled={approvalBusy}
              >
                {approvalBusy ? 'Installing...' : 'Approve & Install'}
              </button>
            </footer>
          </section>
        </div>
      )}

      {pendingConversionServer && (
        <div className="approval-modal-overlay" role="presentation">
          <section
            className="approval-modal conversion-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="conversion-modal-title"
            aria-describedby="conversion-modal-description"
            tabIndex={-1}
            ref={conversionDialogRef}
            onKeyDown={handleConversionDialogKeyDown}
          >
            <header className="approval-modal-header">
              <h2 id="conversion-modal-title">Convert External Server to Managed</h2>
              <p id="conversion-modal-description">
                Convert <strong>{pendingConversionServer.name}</strong> to managed control for{' '}
                {formatClient(pendingConversionServer.client)}.
              </p>
            </header>

            <section className="risk-banner risk-banner-medium">
              <span className="risk-banner-label">Brief downtime expected during conversion</span>
            </section>

            <section className="approval-section">
              <h3>What will happen</h3>
              <ul className="approval-list">
                <li>Reinstall into manager-controlled path under `~/.mcp-manager/servers`.</li>
                <li>Re-run static capability analysis and risk scoring with managed provenance.</li>
                <li>Update manifest ownership to `managed: true` and persist install path.</li>
                <li>Regenerate and sync MCP client config outputs.</li>
              </ul>
            </section>

            <section className="approval-section">
              <h3>Downtime warning</h3>
              <p className="approval-warning">
                The server process may briefly restart while configs are synced. Active sessions can pause momentarily.
              </p>
            </section>

            {conversionError && <p className="inline-error approval-inline-error">{conversionError.message}</p>}

            <footer className="approval-actions">
              <button
                type="button"
                className="row-action"
                onClick={handleCancelPendingConversion}
                disabled={conversionBusy}
              >
                Cancel
              </button>
              <button
                type="button"
                className="add-server-button approval-confirm"
                onClick={handleApprovePendingConversion}
                disabled={conversionBusy}
              >
                {conversionBusy ? 'Converting...' : 'Convert to Managed'}
              </button>
            </footer>
          </section>
        </div>
      )}
    </main>
  )
}

export default App
