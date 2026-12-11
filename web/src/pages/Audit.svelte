<script>
  import { t } from 'svelte-i18n'
  import { api } from '../lib/api.js'
  import ErrorBanner from '../lib/ErrorBanner.svelte'
  import { currentOrg } from '../lib/store.js'
  import { reportPageLoad } from '../lib/pageLoad.js'
  import { formatDate } from '../lib/format.js'
  import DataTable from '../lib/DataTable.svelte'
  import Pagination from '../lib/Pagination.svelte'
  import SearchInput from '../lib/SearchInput.svelte'
  import { readQuery, writeQuery } from '../lib/tableState.js'

  // Tab + filter state lives in the URL query string so it survives route changes,
  // reloads, and copied links. Lifecycle keys: type/q/page/limit; admin keys: action/aq/apage/alimit.
  // since defaults to 30d, not all-time: the lifecycle feed's default load (and its search)
  // scans the whole window on the server, and an unbounded window is what made big instances
  // time out. "All time" stays available in the window select.
  const DEFAULTS = { tab: 'lifecycle', type: '', q: '', since: '30d', page: 1, limit: 50, action: '', aq: '', apage: 1, alimit: 50 }
  const init = readQuery(DEFAULTS)

  function sync() {
    writeQuery({
      tab: activeTab,
      type: lcFilterType, q: lcSearch, since: lcSince, page: lcPage, limit: lcLimit,
      action: adFilterAction, aq: adSearch, apage: adPage, alimit: adLimit,
    }, DEFAULTS)
  }

  // Tab state — Lifecycle (activity feed) is the default; Admin actions (audit_log) loads when its tab is selected.
  let activeTab = init.tab

  // ── Lifecycle tab (activity) ─────────────────────────────────────────────
  /** The route transition this page was mounted for, supplied by RouteView. @type {number | null} */
  export let pageToken = null

  let lcItems = [], lcLoading = true, lcError = ''
  // The lifecycle feed is what this page opens on, so it is what the deferred navigation waits
  // for — the admin-actions tab loads only once selected, which is a click, not a page arrival.
  $: reportPageLoad(pageToken, lcLoading)
  let lcFilterType = init.type
  let lcSearch = init.q
  // Time window (''|24h|7d|30d|90d). The dashboard's blocked-pull tiles deep-link here with
  // since=30d so the feed shows exactly the events they counted.
  let lcSince = init.since
  let lcPage = init.page, lcLimit = init.limit, lcTotal = 0, lcTotalCapped = false
  // The search term the current rows were actually fetched with — not the live input, which
  // changes on every keystroke ahead of the debounce.
  let lcAppliedSearch = ''
  // A search whose scan window the server truncated and which matched nothing in it. Reported
  // as its own empty state: "no results" would imply the whole history was searched.
  $: lcSearchTruncated = lcAppliedSearch !== '' && lcTotalCapped && lcItems.length === 0
  // Request sequence — page/filter/search changes can fire overlapping loads; a response whose
  // token no longer matches the latest issued request is stale and must not overwrite newer state.
  let lcSeq = 0

  $: lcColumns = [
    { key: 'createdAt',  label: $t('activity.columns.time'),   sortable: true, defaultDir: 'desc', width: '150px' },
    { key: 'eventType',  label: $t('activity.columns.event'),  sortable: true, width: '110px' },
    { key: 'purl',       label: $t('activity.columns.purl'),   sortable: true },
    { key: 'detail',     label: $t('activity.columns.detail'), sortable: true, width: '200px' },
    { key: 'actorEmail', label: $t('activity.columns.actor'),  sortable: true, width: '180px' },
  ]

  async function loadLifecycle() {
    const mine = ++lcSeq
    lcLoading = true
    lcError = ''
    try {
      const p = { page: lcPage, limit: lcLimit }
      if (lcFilterType) p.event_type = lcFilterType
      if (lcSearch) p.search = lcSearch
      if (lcSince) p.since = lcSince
      const data = await api.getActivity(p)
      if (mine !== lcSeq) return
      lcItems = data.items
      lcTotal = data.total
      lcTotalCapped = data.totalCapped ?? false
      lcAppliedSearch = lcSearch
    } catch (e) {
      if (mine !== lcSeq) return
      lcError = e.message
    } finally {
      if (mine === lcSeq) lcLoading = false
    }
  }

  function lcOnPageChange(e) { lcPage = e.detail.page; sync(); loadLifecycle() }
  function lcOnLimitChange(e) { lcLimit = e.detail.limit; lcPage = 1; sync(); loadLifecycle() }
  function lcOnFilterChange() { lcPage = 1; sync(); loadLifecycle() }
  function lcOnSearch() { lcPage = 1; sync(); loadLifecycle() }

  async function lcExport() {
    try {
      const p = {}
      if (lcFilterType) p.event_type = lcFilterType
      if (lcSearch) p.search = lcSearch
      if (lcSince) p.since = lcSince
      await api.exportActivity(p)
    } catch (e) { lcError = e.message }
  }
  async function adExport() {
    try {
      const p = {}
      if (adFilterAction) p.action = adFilterAction
      if (adSearch) p.search = adSearch
      await api.exportAudit(p)
    } catch (e) { adError = e.message }
  }

  const EVENT_COLORS = {
    first_fetch: 'first-fetch',
    push: 'hosted',
    pull: 'proxy',
    cache_miss: 'warning',
    vuln_scan: 'vuln-scan',
    vuln_scan_pass: 'vuln-scan',
    vuln_rescan_pass: 'vuln-scan',
    delete: 'yanked',
    blocked: 'yanked',
    blocked_vuln_score: 'yanked',
    blocked_manual: 'yanked',
    blocked_release_age: 'yanked',
    blocked_malicious: 'yanked',
    blocked_kev: 'yanked',
    blocked_epss: 'yanked',
    blocked_deprecated: 'yanked',
    manual_block: 'warning',
    manual_unblock: 'unblock',
  }
  const SYSTEM_EVENTS = new Set(['vuln_scan', 'vuln_scan_pass', 'vuln_rescan_pass'])

  // ── Admin actions tab (audit_log scope='tenant') ─────────────────────────
  let adItems = [], adLoading = false, adError = ''
  let adFilterAction = init.action
  let adSearch = init.aq
  let adPage = init.apage, adLimit = init.alimit, adTotal = 0, adTotalCapped = false
  // See lcAppliedSearch / lcSearchTruncated.
  let adAppliedSearch = ''
  $: adSearchTruncated = adAppliedSearch !== '' && adTotalCapped && adItems.length === 0
  // See lcSeq.
  let adSeq = 0

  // Tenant audit actions, grouped for the filter dropdown. Backend uses exact-match
  // filtering on the action column at scope='tenant'; system-scope actions
  // (tenant.created, system_admin.*, instance_settings_updated) are deliberately
  // excluded because ListAuditAsync filters them out and they'd be dead options.
  // Mirrors the catalogue tracked in en.json#audit.actions / en.json#audit.groups.
  const TENANT_AUDIT_ACTION_GROUPS = [
    // `push` is dual-written into audit_log by PublishAuditor as well as into the activity
    // feed. Until that dual-write is swept it is a real, and on a busy tenant a dominant,
    // slice of this list — so it needs to be selectable and, more to the point, excludable.
    { labelKey: 'audit.groups.packages',     actions: ['push'] },
    { labelKey: 'audit.groups.tenantConfig', actions: ['org_settings_updated', 'retention_updated', 'proxy_settings_updated', 'tenant.setting.change'] },
    // No login.success — ListAuditAsync excludes it from this list (a routine login is not a
    // config change; it lives in the Lifecycle feed). Listing it here would be a dead option.
    { labelKey: 'audit.groups.auth',         actions: ['login.failure', 'lockout.triggered', 'user.password_changed', 'user.language_changed'] },
    // Credential-state changes only. The MFA login steps (mfa.trusted_device_used,
    // mfa.recovery_code_used) are activity events, not audit_log ones — filter them on the
    // Lifecycle tab. Listing them here would be a dead option.
    { labelKey: 'audit.groups.mfa',          actions: ['mfa.enrolled', 'mfa.disabled', 'mfa.recovery_codes_regenerated', 'mfa.trusted_device_added'] },
    { labelKey: 'audit.groups.saml',         actions: ['saml.config_updated', 'saml.metadata_uploaded', 'saml.config_deleted', 'auth.saml.login.success', 'auth.saml.login.failure', 'auth.saml.user_linked', 'auth.saml.user_provisioned', 'auth.saml.test.success'] },
    { labelKey: 'audit.groups.tokens',       actions: ['token_created', 'token_revoked', 'service_token_created', 'service_token_revoked'] },
    { labelKey: 'audit.groups.usersInvites', actions: ['member_role_changed', 'member_removed', 'invite_created', 'invite_deleted', 'invite_accept_blocked'] },
    { labelKey: 'audit.groups.lists',        actions: ['allowlist_added', 'allowlist_removed', 'blocklist_added', 'blocklist_removed'] },
    { labelKey: 'audit.groups.licenses',     actions: ['license_policy_mode_changed', 'license_allowlist_added', 'license_allowlist_updated', 'license_allowlist_removed', 'license_blocklist_added', 'license_blocklist_updated', 'license_blocklist_removed', 'package_note_added', 'package_note_updated', 'package_note_removed'] },
    { labelKey: 'audit.groups.claims',       actions: ['claim.create', 'claim.transition', 'claim.release'] },
    { labelKey: 'audit.groups.supplyChain',  actions: ['allowlist_blocked', 'conflict_resolved'] },
    { labelKey: 'audit.groups.upstream',     actions: ['upstream_response_too_large', 'ssrf_blocked', 'checksum_failure'] },
  ]

  // Ecosystem and PURL are carried on every audit_log row and already returned by the API, but
  // only package-scoped actions (push, allowlist_blocked, checksum_failure) populate them — a
  // config change has no artifact. Rendering them is what makes a `push` row state what was
  // pushed instead of reading as a bare verb with an empty detail.
  $: adColumns = [
    { key: 'createdAt',  label: $t('audit.columns.time'),      sortable: true, defaultDir: 'desc', width: '150px' },
    { key: 'action',     label: $t('audit.columns.action'),    sortable: true, width: '200px' },
    { key: 'ecosystem',  label: $t('audit.columns.ecosystem'), sortable: true, width: '90px' },
    { key: 'purl',       label: $t('audit.columns.purl'),      sortable: true },
    { key: 'actorEmail', label: $t('audit.columns.actor'),     sortable: true, width: '180px' },
    { key: 'detail',     label: $t('audit.columns.detail'),    sortable: true },
  ]

  async function loadAdmin() {
    const mine = ++adSeq
    adLoading = true
    adError = ''
    try {
      const p = { page: adPage, limit: adLimit }
      if (adFilterAction) p.action = adFilterAction
      if (adSearch) p.search = adSearch
      const data = await api.getAudit(p)
      if (mine !== adSeq) return
      adItems = data.items
      adTotal = data.total
      adTotalCapped = data.totalCapped ?? false
      adAppliedSearch = adSearch
    } catch (e) {
      if (mine !== adSeq) return
      adError = e.message
    } finally {
      if (mine === adSeq) adLoading = false
    }
  }

  function adOnPageChange(e) { adPage = e.detail.page; sync(); loadAdmin() }
  function adOnLimitChange(e) { adLimit = e.detail.limit; adPage = 1; sync(); loadAdmin() }
  function adOnFilterChange() { adPage = 1; sync(); loadAdmin() }
  function adOnSearch() { adPage = 1; sync(); loadAdmin() }

  function selectTab(tab) {
    activeTab = tab
    sync()
    if (tab === 'admin') loadAdmin()
  }

  // Reload everything when the org changes. Both tabs' state is reset; the inactive tab refetches
  // the next time it's selected.
  $: org = $currentOrg
  $: if (org) {
    loadLifecycle()
    if (activeTab === 'admin') loadAdmin()
  }
</script>

<div class="page">
  <div class="page-header">
    <h1 class="page-title">{$t('audit.title')}</h1>
  </div>

  <div class="tabs" role="tablist">
    <button class="tab" class:active={activeTab === 'lifecycle'} role="tab" aria-selected={activeTab === 'lifecycle'} on:click={() => selectTab('lifecycle')}>
      {$t('audit.tabs.lifecycle')}
    </button>
    <button class="tab" class:active={activeTab === 'admin'} role="tab" aria-selected={activeTab === 'admin'} on:click={() => selectTab('admin')}>
      {$t('audit.tabs.adminActions')}
    </button>
  </div>

  {#if activeTab === 'lifecycle'}
    <div class="page-toolbar">
      <SearchInput class="toolbar-search" placeholder={$t('activity.searchPlaceholder')}
        bind:value={lcSearch} on:search={lcOnSearch} />
      <select bind:value={lcFilterType} on:change={lcOnFilterChange} class="event-select">
        <option value="">{$t('activity.allEvents')}</option>
        <option value="first_fetch">{$t('activity.events.firstFetch')}</option>
        <option value="push">{$t('activity.events.push')}</option>
        <option value="import">{$t('activity.events.import')}</option>
        <option value="download">{$t('activity.events.download')}</option>
        <option value="vuln_scan">{$t('activity.events.vulnScan')}</option>
        <option value="vuln_scan_pass">{$t('activity.events.vulnScanPass')}</option>
        <option value="vuln_rescan_pass">{$t('activity.events.vulnRescanPass')}</option>
        <option value="delete">{$t('activity.events.delete')}</option>
        <option value="manual_block">{$t('activity.events.manualBlock')}</option>
        <option value="manual_unblock">{$t('activity.events.manualUnblock')}</option>
        <option value="blocked">{$t('activity.events.blocked')}</option>
        <option value="blocked_manual">{$t('activity.events.blockedManual')}</option>
        <option value="blocked_release_age">{$t('activity.events.blockedReleaseAge')}</option>
        <option value="blocked_malicious">{$t('activity.events.blockedMalicious')}</option>
        <option value="blocked_kev">{$t('activity.events.blockedKev')}</option>
        <option value="blocked_epss">{$t('activity.events.blockedEpss')}</option>
        <option value="blocked_vuln_score">{$t('activity.events.blockedVulnScore')}</option>
        <option value="blocked_deprecated">{$t('activity.events.blockedDeprecated')}</option>
        <option value="login.success">{$t('activity.events.loginSuccess')}</option>
        <option value="login.failure">{$t('activity.events.loginFailure')}</option>
        <option value="login.locked">{$t('activity.events.loginLocked')}</option>
        <option value="mfa.trusted_device_used">{$t('activity.events.mfaTrustedDeviceUsed')}</option>
        <option value="mfa.recovery_code_used">{$t('activity.events.mfaRecoveryCodeUsed')}</option>
      </select>
      <select bind:value={lcSince} on:change={lcOnFilterChange} class="event-select" aria-label={$t('activity.window.label')}>
        <option value="">{$t('activity.window.all')}</option>
        <option value="24h">{$t('activity.window.24h')}</option>
        <option value="7d">{$t('activity.window.7d')}</option>
        <option value="30d">{$t('activity.window.30d')}</option>
        <option value="90d">{$t('activity.window.90d')}</option>
      </select>
      <button type="button" on:click={lcExport}>{$t('activity.export')}</button>
    </div>

    <ErrorBanner message={lcError} />
    <DataTable
      columns={lcColumns}
      rows={lcItems}
      loading={lcLoading}
      loadingRows={lcLimit}
      memoryKey="audit:lifecycle"
      initialSort={{ key: 'createdAt', dir: 'desc' }}
      emptyText={lcSearchTruncated ? $t('activity.emptySearchCapped') : $t('activity.empty')}
      tableClass="table-auto activity-table"
      let:row={ev}
    >
      <tr class:first-fetch-row={ev.eventType === 'first_fetch'}>
        <td class="nowrap text-muted">{$formatDate(ev.createdAt)}</td>
        <td class="nowrap"><span class="badge {EVENT_COLORS[ev.eventType] || ''}">{ev.eventType}</span></td>
        <td class="mono purl-cell" title={ev.purl ?? ''}>{ev.purl ?? '—'}</td>
        <td class="detail-cell text-muted t-sm" title={ev.detail ?? ''}>
          {#if ev.detail && ev.sourceIp}{ev.detail} · {ev.sourceIp}
          {:else if ev.detail}{ev.detail}
          {:else if ev.sourceIp}{ev.sourceIp}
          {:else}—
          {/if}
        </td>
        <td class="actor-cell text-muted">{ev.actorEmail ?? (SYSTEM_EVENTS.has(ev.eventType) ? $t('activity.system') : $t('activity.anonymous'))}</td>
      </tr>
    </DataTable>

    <Pagination total={lcTotal} totalCapped={lcTotalCapped} page={lcPage} limit={lcLimit}
      on:pagechange={lcOnPageChange}
      on:limitchange={lcOnLimitChange} />
  {:else}
    <div class="page-toolbar">
      <SearchInput class="toolbar-search" placeholder={$t('audit.searchPlaceholder')}
        bind:value={adSearch} on:search={adOnSearch} />
      <select bind:value={adFilterAction} on:change={adOnFilterChange} class="event-select">
        <option value="">{$t('audit.allActions')}</option>
        {#each TENANT_AUDIT_ACTION_GROUPS as g (g.labelKey)}
          <optgroup label={$t(g.labelKey)}>
            {#each g.actions as a (a)}
              <option value={a}>{$t(`audit.actions.${a}`)}</option>
            {/each}
          </optgroup>
        {/each}
      </select>
      <button type="button" on:click={adExport}>{$t('audit.export')}</button>
    </div>

    <ErrorBanner message={adError} />
    <DataTable
      columns={adColumns}
      rows={adItems}
      loading={adLoading}
      loadingRows={adLimit}
      memoryKey="audit:admin"
      initialSort={{ key: 'createdAt', dir: 'desc' }}
      emptyText={adSearchTruncated ? $t('audit.emptySearchCapped') : $t('audit.empty')}
      tableClass="table-auto audit-table"
      let:row={e}
    >
      <tr>
        <td class="nowrap text-muted">{$formatDate(e.createdAt)}</td>
        <td><code>{e.action}</code></td>
        <td class="nowrap text-muted t-sm">{e.ecosystem ?? '—'}</td>
        <td class="mono purl-cell" title={e.purl ?? ''}>{e.purl ?? '—'}</td>
        <td class="actor-cell text-muted">{e.actorEmail ?? e.actorId ?? '—'}</td>
        <td class="audit-detail-cell">{e.detail || '—'}</td>
      </tr>
    </DataTable>

    <Pagination total={adTotal} totalCapped={adTotalCapped} page={adPage} limit={adLimit}
      on:pagechange={adOnPageChange}
      on:limitchange={adOnLimitChange} />
  {/if}
</div>

<style>
  .first-fetch-row td { background: var(--badge-warning-bg) !important; color: var(--badge-warning-text); }
  .nowrap { white-space: nowrap; }
  /* Floors keep the flexible columns from collapsing to one character per line once the fixed
     columns take the row at 1024; past them the table scrolls inside DataTable's container.
     The table-level floors are global because the class lands on DataTable's own element. */
  :global(table.activity-table) { min-width: 840px; }
  :global(table.audit-table) { min-width: 900px; }
  .purl-cell { font-size: 12px; overflow-wrap: anywhere; min-width: 160px; }
  .detail-cell { overflow-wrap: anywhere; min-width: 200px; }
  .actor-cell { overflow-wrap: anywhere; }
  .event-select { width: auto; }
  :global(.badge.vuln-scan) { background: var(--badge-sky-bg); color: var(--badge-sky-text); }

  code { background: var(--bg); padding: 2px 6px; border-radius: 3px; font-size: 12px; }
  .audit-detail-cell { font-family: var(--font-mono, monospace); font-size: 12px; color: var(--text2); white-space: pre-wrap; overflow-wrap: anywhere; min-width: 200px; }
</style>
