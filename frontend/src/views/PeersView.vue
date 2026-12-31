<!-- 本页面实现 DN42 Peer 审核与全生命周期管理: 通过视图选择框切换「Added Peers」与「Awaiting Pass」两页, 支持外部申请待审、管理员手动 Pass 写入节点配置、编辑、强制同步、启停、删除与对端配置生成. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('peers.title') }}</h1>
          <p class="muted">
            {{ t('peers.subtitle') }}
          </p>
        </div>
        <div class="head-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loading"
            @click="loadAll"
          >
            {{ loading ? t('common.refreshing') : t('common.refresh') }}
          </button>
          <button
            type="button"
            class="btn btn-primary"
            @click="openCreateForm"
          >
            {{ isAdmin ? t('peers.addPeer') : t('peers.requestPeer') }}
          </button>
        </div>
      </div>

      <!-- 页面切换选择框: Added Peers / Awaiting Pass -->
      <div class="peer-view-switcher" role="tablist" :aria-label="t('peers.viewSelectorAria')">
        <button
          type="button"
          role="tab"
          class="view-tab"
          :class="{ active: activePeerView === 'passed' }"
          :aria-selected="activePeerView === 'passed'"
          @click="activePeerView = 'passed'"
        >
          <span>{{ t('peers.tabAdded') }}</span>
          <span class="tab-count mono">{{ passedPeers.length }}</span>
        </button>
        <button
          type="button"
          role="tab"
          class="view-tab"
          :class="{ active: activePeerView === 'awaiting' }"
          :aria-selected="activePeerView === 'awaiting'"
          @click="activePeerView = 'awaiting'"
        >
          <span>{{ t('peers.tabAwaiting') }}</span>
          <span
            class="tab-count mono"
            :class="{ 'tab-count-warn': awaitingPeers.length > 0 }"
          >
            {{ awaitingPeers.length }}
          </span>
        </button>
      </div>

      <!-- 筛选栏 -->
      <div class="filter-bar">
        <div class="field filter-field">
          <label class="field-label" for="peer-filter-node">{{ t('peers.filterByNode') }}</label>
          <select id="peer-filter-node" v-model="filterNodeId" class="input" @change="loadPeers">
            <option value="">{{ t('peers.allNodes') }}</option>
            <option v-for="n in nodes" :key="n.id" :value="String(n.id)">
              {{ n.name }} ({{ n.region }})
            </option>
          </select>
        </div>
        <div class="field filter-field">
          <label class="field-label" for="peer-filter-asn">{{ t('peers.filterByAsn') }}</label>
          <input
            id="peer-filter-asn"
            v-model.trim="filterAsn"
            class="input mono"
            placeholder="AS4242420001"
            @keyup.enter="loadPeers"
          />
        </div>
        <div class="filter-actions">
          <button type="button" class="btn btn-secondary" @click="loadPeers">
            {{ t('peers.applyFilter') }}
          </button>
          <button
            v-if="filterNodeId || filterAsn"
            type="button"
            class="btn btn-secondary"
            @click="resetFilters"
          >
            {{ t('common.clear') }}
          </button>
        </div>
      </div>

      <div v-if="tableError" class="notice notice-error block-gap" role="alert">
        {{ tableError }}
      </div>

      <div v-if="deployNotice" class="notice block-gap" :class="deployNotice.type === 'error' ? 'notice-error' : deployNotice.type === 'warn' ? 'notice-warn' : 'notice-ok'">
        <div>{{ deployNotice.title }}</div>
        <pre v-if="deployNotice.output" class="inline-pre mono">{{ deployNotice.output }}</pre>
      </div>

      <!-- 视图 1: 已通过并写入节点配置的 Peers -->
      <template v-if="activePeerView === 'passed'">
        <div v-if="!loading && passedPeers.length === 0" class="empty-state">
          <p class="empty-title">{{ t('peers.emptyPassedTitle') }}</p>
          <p class="muted">
            <template v-if="awaitingPeers.length > 0">
              {{ t('peers.emptyPassedWithAwaiting', { count: awaitingPeers.length }) }}
            </template>
            <template v-else>
              {{ t('peers.emptyPassedDefault') }}
            </template>
          </p>
        </div>

        <div v-else-if="passedPeers.length > 0" class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>{{ t('peers.colAsnInterface') }}</th>
                <th v-if="isAdmin">{{ t('peers.colOwner') }}</th>
                <th>{{ t('common.node') }}</th>
                <th>{{ t('peers.colPortEndpoint') }}</th>
                <th>{{ t('peers.colTunnelIps') }}</th>
                <th>{{ t('peers.colBgp') }}</th>
                <th>{{ t('common.status') }}</th>
                <th>{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="peer in passedPeers" :key="peer.id">
                <td>
                  <div class="mono strong-cell">AS{{ peer.asn }}</div>
                  <div class="mono muted sub-cell">{{ peer.ifName }}</div>
                </td>
                <td v-if="isAdmin" class="mono">
                  {{ peer.username || `#${peer.userId}` }}
                </td>
                <td>
                  <div>{{ peer.nodeName || t('peers.nodeFallback', { id: peer.nodeId }) }}</div>
                  <div class="muted sub-cell">{{ peer.nodeRegion || '' }}</div>
                </td>
                <td>
                  <div class="mono">
                    {{ peer.localWgPort ? `UDP ${peer.localWgPort}` : t('peers.portReleased') }}
                    <span v-if="peer.mtu > 0" class="muted"> · MTU {{ peer.mtu }}</span>
                    <span v-if="peer.persistentKeepalive > 0" class="muted"> ({{ peer.persistentKeepalive }}s)</span>
                  </div>
                  <div class="mono muted sub-cell">{{ peer.wgEndpoint || t('peers.dynamicEndpoint') }}</div>
                </td>
                <td class="mono sub-lines">
                  <div v-if="peer.ipv4">{{ peer.ipv4 }}</div>
                  <div v-if="peer.ipv6">{{ peer.ipv6 }}</div>
                  <div v-if="peer.linkLocalIpv6">{{ peer.linkLocalIpv6 }}</div>
                </td>
                <td>
                  <div class="tag-stack">
                    <span v-if="peer.mpBgp" class="badge badge-signal">MP-BGP</span>
                    <span v-if="peer.extendedNextHop" class="badge">ExtNH</span>
                  </div>
                </td>
                <td>
                  <div class="tag-stack">
                    <span class="badge badge-ok">{{ t('peers.badgePassed') }}</span>
                    <span class="badge" :class="statusBadgeClass(peer.status)">
                      {{ formatPeerStatus(peer.status) }}
                    </span>
                  </div>
                </td>
                <td>
                  <div class="row-actions">
                    <button
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="openConfigPanel(peer)"
                    >
                      {{ t('peers.btnConfig') }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="openEditForm(peer)"
                    >
                      {{ t('common.edit') }}
                    </button>
                    <button
                      v-if="peer.status !== 'suspended'"
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="openPeerActionConfirm('sync', peer)"
                    >
                      {{ t('peers.btnSync') }}
                    </button>
                    <button
                      v-if="isAdmin"
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="openPeerActionConfirm(peer.status === 'suspended' ? 'resume' : 'suspend', peer)"
                    >
                      {{ peer.status === 'suspended' ? t('peers.btnResume') : t('peers.btnSuspend') }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost-danger"
                      @click="openPeerActionConfirm('delete', peer)"
                    >
                      {{ t('common.delete') }}
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- 视图 2: 等待管理员手动审核通过的 Awaiting Pass Peers -->
      <template v-else>
        <div class="notice block-gap">
          <template v-if="isAdmin">
            {{ t('peers.awaitingAdminNoticeBefore') }} <strong>{{ t('peers.btnPass') }}</strong>{{ t('peers.awaitingAdminNoticeAfter') }}
          </template>
          <template v-else>
            {{ t('peers.awaitingUserNoticeBefore') }} <strong>{{ t('peers.tabAdded') }}</strong>{{ t('peers.awaitingUserNoticeAfter') }}
          </template>
        </div>

        <div v-if="!loading && awaitingPeers.length === 0" class="empty-state">
          <p class="empty-title">{{ t('peers.emptyAwaitingTitle') }}</p>
          <p class="muted">
            <template v-if="isAdmin">
              {{ t('peers.emptyAwaitingAdmin') }}
            </template>
            <template v-else>
              {{ t('peers.emptyAwaitingUser') }}
            </template>
          </p>
        </div>

        <div v-else-if="awaitingPeers.length > 0" class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>{{ t('peers.colAsnInterface') }}</th>
                <th v-if="isAdmin">{{ t('peers.colApplicant') }}</th>
                <th>{{ t('common.node') }}</th>
                <th>{{ t('peers.colPortEndpoint') }}</th>
                <th>{{ t('peers.colTunnelIps') }}</th>
                <th>{{ t('peers.colBgp') }}</th>
                <th>{{ t('peers.colApproval') }}</th>
                <th>{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="peer in awaitingPeers" :key="peer.id">
                <td>
                  <div class="mono strong-cell">AS{{ peer.asn }}</div>
                  <div class="mono muted sub-cell">{{ peer.ifName }}</div>
                </td>
                <td v-if="isAdmin" class="mono">
                  {{ peer.username || `#${peer.userId}` }}
                </td>
                <td>
                  <div>{{ peer.nodeName || t('peers.nodeFallback', { id: peer.nodeId }) }}</div>
                  <div class="muted sub-cell">{{ peer.nodeRegion || '' }}</div>
                </td>
                <td>
                  <div class="mono">
                    {{ peer.localWgPort ? `UDP ${peer.localWgPort}` : t('peers.unallocated') }}
                    <span v-if="peer.mtu > 0" class="muted"> · MTU {{ peer.mtu }}</span>
                    <span v-if="peer.persistentKeepalive > 0" class="muted"> ({{ peer.persistentKeepalive }}s)</span>
                  </div>
                  <div class="mono muted sub-cell">{{ peer.wgEndpoint || t('peers.dynamicEndpoint') }}</div>
                </td>
                <td class="mono sub-lines">
                  <div v-if="peer.ipv4">{{ peer.ipv4 }}</div>
                  <div v-if="peer.ipv6">{{ peer.ipv6 }}</div>
                  <div v-if="peer.linkLocalIpv6">{{ peer.linkLocalIpv6 }}</div>
                </td>
                <td>
                  <div class="tag-stack">
                    <span v-if="peer.mpBgp" class="badge badge-signal">MP-BGP</span>
                    <span v-if="peer.extendedNextHop" class="badge">ExtNH</span>
                  </div>
                </td>
                <td>
                  <span class="badge badge-warn">{{ t('peers.badgeAwaitingPass') }}</span>
                </td>
                <td>
                  <div class="row-actions">
                    <button
                      v-if="isAdmin"
                      type="button"
                      class="btn btn-primary btn-compact"
                      @click="openPeerActionConfirm('pass', peer)"
                    >
                      {{ t('peers.btnPass') }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="openConfigPanel(peer)"
                    >
                      {{ t('peers.btnConfig') }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="openEditForm(peer)"
                    >
                      {{ t('common.edit') }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-ghost-danger"
                      @click="openPeerActionConfirm('delete', peer)"
                    >
                      {{ isAdmin ? t('peers.btnReject') : t('common.cancel') }}
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </section>

    <!-- 创建 / 编辑 Peer 弹出对话框 -->
    <BaseDialog
      v-model="showForm"
      :title="formMode === 'create' ? (isAdmin ? t('peers.addPeer') : t('peers.requestPeer')) : t('peers.dialogEditTitle', { asn: editingPeer?.asn })"
      :subtitle="formSubtitle"
      max-width="820px"
      @close="closeForm"
    >
      <form class="dialog-form" @submit.prevent="submitPeerForm">
        <div v-if="formError" class="notice notice-error" role="alert">
          {{ formError }}
        </div>

        <div v-if="formMode === 'create' && !isAdmin" class="notice">
          {{ t('peers.userSubmitNoticeBefore') }} <strong>{{ t('peers.tabAwaiting') }}</strong> {{ t('peers.userSubmitNoticeAfter') }}
        </div>

        <div v-if="formMode === 'create' && userAsns.length === 0 && !isAdmin" class="notice notice-warn">
          {{ t('peers.noAsnWarnBefore') }}
          <router-link to="/asns" @click="closeForm">{{ t('nav.asns') }}</router-link>
          {{ t('peers.noAsnWarnAfter') }}
        </div>

        <!-- 管理员专属: 粘贴 WireGuard 配置一键解析填充 -->
        <div v-if="isAdmin && formMode === 'create'" class="wg-import-box">
          <div class="wg-import-head">
            <div>
              <span class="field-label">{{ t('peers.wgImportTitle') }}</span>
              <span class="field-hint">
                {{ t('peers.wgImportHintBefore') }} <span class="mono">.conf</span> {{ t('peers.wgImportHintAfter') }}
              </span>
            </div>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="showWgImport = !showWgImport"
            >
              {{ showWgImport ? t('peers.hidePasteBox') : t('peers.pasteWgConfig') }}
            </button>
          </div>

          <div v-if="showWgImport" class="wg-import-body">
            <textarea
              v-model="wgImportText"
              class="input mono wg-import-textarea"
              rows="5"
              placeholder="[Interface]&#10;ListenPort = 20001&#10;MTU = 1420&#10;[Peer]&#10;PublicKey = ...&#10;Endpoint = peer.example.net:51820&#10;PersistentKeepalive = 25"
            ></textarea>
            <div class="wg-import-actions">
              <button
                type="button"
                class="btn btn-secondary btn-compact"
                :disabled="!wgImportText.trim()"
                @click="applyWireGuardImport"
              >
                {{ t('peers.parseAndFill') }}
              </button>
              <button
                v-if="wgImportText"
                type="button"
                class="btn btn-secondary btn-compact"
                @click="clearWireGuardImport"
              >
                {{ t('common.clear') }}
              </button>
              <span v-if="wgImportNotice" class="field-hint">{{ wgImportNotice }}</span>
            </div>
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="pf-node">{{ t('peers.edgeNode') }}</label>
            <select
              id="pf-node"
              v-model.number="form.nodeId"
              class="input"
              :disabled="formMode === 'edit'"
              required
            >
              <option :value="0" disabled>{{ t('peers.selectEdgeNode') }}</option>
              <option
                v-for="n in nodes"
                :key="n.id"
                :value="n.id"
                :disabled="formMode === 'create' && n.status !== 'online'"
              >
                {{ t('peers.nodeOptionFormat', { name: n.name, region: n.region, peerCount: n.peerCount, maxPeers: n.maxPeers, status: formatNodeStatus(n.status) }) }}
              </option>
            </select>
          </div>

          <div class="field">
            <label class="field-label" for="pf-asn">{{ t('peers.yourDn42Asn') }}</label>
            <select
              v-if="formMode === 'create' && !isAdmin"
              id="pf-asn"
              v-model="form.asn"
              class="input mono"
              :disabled="userAsns.length === 0"
              required
            >
              <option value="" disabled>
                {{ userAsns.length > 0 ? t('peers.selectVerifiedAsn') : t('peers.noVerifiedAsnBound') }}
              </option>
              <option v-for="item in userAsns" :key="item.asn" :value="String(item.asn)">
                AS{{ item.asn }}{{ item.mntner ? ` (${item.mntner})` : '' }}
              </option>
            </select>
            <input
              v-else
              id="pf-asn"
              v-model.trim="form.asn"
              class="input mono"
              placeholder="AS4242420001"
              :disabled="formMode === 'edit'"
              required
            />
            <span v-if="formMode === 'create' && !isAdmin" class="field-hint">
              {{ t('peers.verifiedAsnHint') }}
            </span>
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="pf-wg-pub">{{ t('peers.peerWgPubKey') }}</label>
            <input
              id="pf-wg-pub"
              v-model.trim="form.wgPubKey"
              class="input mono"
              :placeholder="t('peers.peerWgPubKeyPlaceholder')"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="pf-wg-ep">{{ t('peers.peerWgEndpoint') }}</label>
            <input
              id="pf-wg-ep"
              v-model.trim="form.wgEndpoint"
              class="input mono"
              :placeholder="t('peers.peerWgEndpointPlaceholder')"
            />
            <span class="field-hint">{{ t('peers.peerWgEndpointHint') }}</span>
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="pf-keepalive">{{ t('peers.persistentKeepalive') }}</label>
            <input
              id="pf-keepalive"
              v-model.number="form.persistentKeepalive"
              type="number"
              min="0"
              max="65535"
              class="input mono"
              placeholder="25"
            />
            <span class="field-hint">{{ t('peers.keepaliveHint') }}</span>
          </div>

          <div class="field">
            <label class="field-label" for="pf-mtu">{{ t('peers.wgMtu') }}</label>
            <input
              id="pf-mtu"
              v-model.number="form.mtu"
              type="number"
              min="0"
              max="9000"
              class="input mono"
              placeholder="1420"
            />
            <span class="field-hint">{{ t('peers.mtuHint') }}</span>
          </div>
        </div>

        <div v-if="isAdmin" class="field">
          <label class="field-label" for="pf-wg-port">
            {{ formMode === 'create' ? t('peers.localWgPortOptional') : t('peers.localWgPort') }}
          </label>
          <input
            id="pf-wg-port"
            v-model="form.localWgPort"
            type="number"
            min="1"
            max="65535"
            class="input mono"
            :placeholder="formMode === 'create' ? t('peers.localWgPortCreatePlaceholder') : t('peers.localWgPortEditPlaceholder')"
          />
          <span class="field-hint">
            {{
              formMode === 'create'
                ? t('peers.localWgPortCreateHint')
                : t('peers.localWgPortEditHint')
            }}
          </span>
        </div>

        <div class="addr-group">
          <div class="addr-group-head">
            <span class="field-label">{{ t('peers.tunnelAddressesTitle') }}</span>
            <span class="field-hint">
              {{ t('peers.tunnelAddressesHintBefore') }}<span class="mono">fe80::</span>{{ t('peers.tunnelAddressesHintAfter') }}
            </span>
          </div>
          <div class="grid-3">
            <div class="field">
              <label class="field-label" for="pf-ll">{{ t('peers.peerLinkLocal') }}</label>
              <input
                id="pf-ll"
                v-model.trim="form.linkLocalIpv6"
                class="input mono"
                placeholder="fe80::2"
              />
            </div>
            <div class="field">
              <label class="field-label" for="pf-ipv4">{{ t('peers.peerDn42Ipv4') }}</label>
              <input
                id="pf-ipv4"
                v-model.trim="form.ipv4"
                class="input mono"
                placeholder="172.22.0.2"
              />
            </div>
            <div class="field">
              <label class="field-label" for="pf-ipv6">{{ t('peers.peerDn42Ipv6') }}</label>
              <input
                id="pf-ipv6"
                v-model.trim="form.ipv6"
                class="input mono"
                placeholder="fd42:1234::2"
              />
            </div>
          </div>
        </div>

        <div class="check-group">
          <label class="check-row">
            <input v-model="form.mpBgp" type="checkbox" />
            <span>{{ t('peers.enableMpBgp') }}</span>
          </label>
          <label class="check-row">
            <input v-model="form.extendedNextHop" type="checkbox" />
            <span>{{ t('peers.enableExtendedNextHop') }}</span>
          </label>
        </div>

        <div class="form-actions">
          <button
            type="submit"
            class="btn btn-primary"
            :disabled="submitting || (formMode === 'create' && !isAdmin && (userAsns.length === 0 || !form.asn))"
          >
            {{
              submitting
                ? (formMode === 'create' && !isAdmin ? t('peers.submitting') : t('common.saving'))
                : formMode === 'create'
                  ? (isAdmin ? t('peers.createPeer') : t('peers.submitRequest'))
                  : t('common.saveChanges')
            }}
          </button>
          <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeForm">
            {{ t('common.cancel') }}
          </button>
        </div>
      </form>
    </BaseDialog>

    <!-- 对端配置模板生成弹出对话框 -->
    <BaseDialog
      :model-value="Boolean(configPeer)"
      :title="configPeer ? t('peers.configDialogTitle', { asn: configPeer.asn }) : ''"
      :subtitle="configPeer ? t('peers.configDialogSubtitle', { ifName: configPeer.ifName, node: configPeer.nodeName || t('peers.nodeFallback', { id: configPeer.nodeId }) }) : ''"
      max-width="960px"
      @update:model-value="handleConfigDialogChange"
    >
      <div v-if="configPeer && !configPeer.isPassed" class="notice notice-warn block-gap">
        {{ t('peers.configAwaitingWarn') }}
      </div>

      <nav class="sub-tabs" :aria-label="t('peers.routerDaemonAria')">
        <button
          v-for="rt in routerTypes"
          :key="rt.value"
          type="button"
          class="sub-tab"
          :class="{ active: routerType === rt.value }"
          @click="selectRouterType(rt.value)"
        >
          {{ rt.label }}
        </button>
      </nav>

      <div v-if="configError" class="notice notice-error" role="alert">
        {{ configError }}
      </div>

      <div v-else-if="configLoading" class="muted">
        {{ t('peers.generatingConfig') }}
      </div>

      <div v-else-if="generatedConfig" class="config-grid">
        <div class="code-block-wrap">
          <div class="code-bar">
            <span>{{ t('peers.wgConfigHeading') }}</span>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyText(generatedConfig.wgConfigText, t('peers.wgConfigCopied'))"
            >
              {{ t('peers.copyWg') }}
            </button>
          </div>
          <pre class="code-plate mono">{{ generatedConfig.wgConfigText }}</pre>
        </div>

        <div class="code-block-wrap">
          <div class="code-bar">
            <span>{{ t('peers.bgpConfigHeading', { router: routerLabel(routerType) }) }}</span>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyText(generatedConfig.bgpConfigText, t('peers.bgpConfigCopied'))"
            >
              {{ t('peers.copyBgp') }}
            </button>
          </div>
          <pre class="code-plate mono">{{ generatedConfig.bgpConfigText }}</pre>
        </div>
      </div>
    </BaseDialog>

    <!-- Peer 同步 / 挂起恢复 / 删除二次确认对话框 -->
    <ConfirmDialog
      v-model="confirmDialog.open"
      :title="confirmDialog.title"
      :message="confirmDialog.message"
      :confirm-text="confirmDialog.confirmText"
      :loading-text="confirmDialog.loadingText"
      :variant="confirmDialog.variant"
      :loading="confirmDialog.loading"
      :error="confirmDialog.error"
      @confirm="executePeerAction"
      @cancel="resetPeerConfirm"
    />

    <!-- 普通用户申请 Peer 成功提示对话框 -->
    <BaseDialog
      v-model="requestSuccessDialog.open"
      :title="t('peers.requestSuccessTitle')"
      :subtitle="t('peers.requestSuccessSubtitle')"
      max-width="500px"
    >
      <div class="request-success-body">
        <div class="notice notice-ok">
          {{ t('peers.requestSuccessNoticeBefore') }} <strong>{{ t('peers.tabAwaiting') }}</strong>{{ t('peers.requestSuccessNoticeMid') }} <strong>{{ t('peers.tabAdded') }}</strong>{{ t('peers.requestSuccessNoticeAfter') }}
        </div>

        <dl class="success-summary">
          <div class="summary-row">
            <dt>{{ t('peers.summaryDn42Asn') }}</dt>
            <dd class="mono">AS{{ requestSuccessDialog.asn }}</dd>
          </div>
          <div v-if="requestSuccessDialog.nodeName" class="summary-row">
            <dt>{{ t('peers.summaryEdgeNode') }}</dt>
            <dd>{{ requestSuccessDialog.nodeName }}</dd>
          </div>
          <div v-if="requestSuccessDialog.ifName" class="summary-row">
            <dt>{{ t('peers.summaryInterface') }}</dt>
            <dd class="mono">{{ requestSuccessDialog.ifName }}</dd>
          </div>
          <div v-if="requestSuccessDialog.allocatedPort" class="summary-row">
            <dt>{{ t('peers.summaryAllocatedPort') }}</dt>
            <dd class="mono">{{ requestSuccessDialog.allocatedPort }}</dd>
          </div>
        </dl>

        <p class="promo-footnote">
          {{ t('peers.promoFootnote') }}
          <a
            href="https://autopeer-dn42.products.nanami.tech/"
            target="_blank"
            rel="noopener noreferrer"
            class="mono"
          >https://autopeer-dn42.products.nanami.tech/</a>
        </p>
      </div>

      <template #footer>
        <button
          type="button"
          class="btn btn-primary"
          @click="requestSuccessDialog.open = false"
        >
          {{ t('common.done') }}
        </button>
      </template>
    </BaseDialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from '../components/BaseDialog.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { nodesApi } from '../api/nodes.js'
import { peersApi } from '../api/peers.js'
import { authState, fetchCurrentUser, isAdmin } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'
import { parseWireGuardPeerConfig } from '../utils/wgParser.js'

const { t } = useI18n()

const routerTypes = [
  { value: 'bird2', label: 'BIRD 2' },
  { value: 'frr', label: 'FRR' },
  { value: 'openbgpd', label: 'OpenBGPD' }
]

const nodes = ref([])
const peers = ref([])
const activePeerView = ref('passed')
const loading = ref(false)
const tableError = ref('')
const deployNotice = ref(null)

const filterNodeId = ref('')
const filterAsn = ref('')

const showForm = ref(false)
const formMode = ref('create')
const editingPeer = ref(null)
const submitting = ref(false)
const formError = ref('')
const showWgImport = ref(false)
const wgImportText = ref('')
const wgImportNotice = ref('')

const form = reactive({
  nodeId: 0,
  asn: '',
  localWgPort: '',
  wgPubKey: '',
  wgEndpoint: '',
  persistentKeepalive: 25,
  mtu: 1420,
  ipv4: '',
  ipv6: '',
  linkLocalIpv6: '',
  mpBgp: true,
  extendedNextHop: true
})

const confirmDialog = reactive({
  open: false,
  action: '',
  peer: null,
  title: '',
  message: '',
  confirmText: '',
  loadingText: '',
  variant: 'primary',
  loading: false,
  error: ''
})

const configPeer = ref(null)
const routerType = ref('bird2')
const configLoading = ref(false)
const configError = ref('')
const generatedConfig = ref(null)

const requestSuccessDialog = reactive({
  open: false,
  asn: '',
  nodeName: '',
  ifName: '',
  allocatedPort: null
})

const userAsns = computed(() => authState.asns || [])
const passedPeers = computed(() => peers.value.filter((p) => Boolean(p.isPassed)))
const awaitingPeers = computed(() => peers.value.filter((p) => !p.isPassed))

const formSubtitle = computed(() => {
  if (formMode.value === 'create') {
    return isAdmin.value
      ? t('peers.subtitleCreateAdmin')
      : t('peers.subtitleCreateUser')
  }
  return editingPeer.value && !editingPeer.value.isPassed
    ? t('peers.subtitleEditPending')
    : t('peers.subtitleEditPassed')
})

function statusBadgeClass(status) {
  if (status === 'active') return 'badge-ok'
  if (status === 'error') return 'badge-danger'
  return ''
}

function formatPeerStatus(status) {
  if (status === 'active') return t('common.peerStatus.active')
  if (status === 'suspended') return t('common.peerStatus.suspended')
  if (status === 'error') return t('common.peerStatus.error')
  if (status === 'pending') return t('common.peerStatus.pending')
  return status || ''
}

function formatNodeStatus(status) {
  if (status === 'online') return t('common.nodeStatus.online')
  if (status === 'maintenance') return t('common.nodeStatus.maintenance')
  if (status === 'offline') return t('common.nodeStatus.offline')
  return status || ''
}

function routerLabel(type) {
  return routerTypes.find((r) => r.value === type)?.label || type
}

// 同时加载节点目录、Peer 列表及当前用户最新绑定 ASN 列表.
async function loadAll() {
  loading.value = true
  tableError.value = ''
  try {
    const [nodesRes, peersRes] = await Promise.all([
      nodesApi.list(),
      peersApi.list(buildFilterParams()),
      fetchCurrentUser().catch(() => null)
    ])
    nodes.value = nodesRes.data?.nodes || []
    peers.value = peersRes.data?.peers || []
  } catch (err) {
    tableError.value = err.message || t('peers.loadFailed')
  } finally {
    loading.value = false
  }
}

function buildFilterParams() {
  const params = {}
  if (filterNodeId.value) params.nodeId = filterNodeId.value
  if (filterAsn.value) params.asn = filterAsn.value
  return params
}

async function loadPeers() {
  loading.value = true
  tableError.value = ''
  try {
    const res = await peersApi.list(buildFilterParams())
    peers.value = res.data?.peers || []
  } catch (err) {
    tableError.value = err.message || t('peers.loadFailed')
  } finally {
    loading.value = false
  }
}

function resetFilters() {
  filterNodeId.value = ''
  filterAsn.value = ''
  loadPeers()
}

function openCreateForm() {
  formMode.value = 'create'
  editingPeer.value = null
  formError.value = ''
  const firstOnline = nodes.value.find((n) => n.status === 'online')
  form.nodeId = firstOnline ? firstOnline.id : 0
  form.asn = userAsns.value.length > 0 ? String(userAsns.value[0].asn) : ''
  form.localWgPort = ''
  form.wgPubKey = ''
  form.wgEndpoint = ''
  form.persistentKeepalive = 25
  form.mtu = 1420
  form.ipv4 = ''
  form.ipv6 = ''
  form.linkLocalIpv6 = ''
  form.mpBgp = true
  form.extendedNextHop = true
  showWgImport.value = false
  wgImportText.value = ''
  wgImportNotice.value = ''
  showForm.value = true
}

// 解析粘贴的 WireGuard 配置文本并自动填充新建 Peer 表单字段.
function applyWireGuardImport() {
  wgImportNotice.value = ''
  formError.value = ''
  const { parsed, matchedFields } = parseWireGuardPeerConfig(wgImportText.value)
  if (matchedFields.length === 0) {
    wgImportNotice.value = t('peers.wgImportNoneFound')
    return
  }
  if (parsed.asn) form.asn = parsed.asn
  if (parsed.localWgPort !== null) form.localWgPort = String(parsed.localWgPort)
  if (parsed.mtu !== null) form.mtu = parsed.mtu
  if (parsed.wgPubKey) form.wgPubKey = parsed.wgPubKey
  if (parsed.wgEndpoint) form.wgEndpoint = parsed.wgEndpoint
  if (parsed.persistentKeepalive !== null) form.persistentKeepalive = parsed.persistentKeepalive
  if (parsed.linkLocalIpv6) form.linkLocalIpv6 = parsed.linkLocalIpv6
  if (parsed.ipv4) form.ipv4 = parsed.ipv4
  if (parsed.ipv6) form.ipv6 = parsed.ipv6

  wgImportNotice.value = t('peers.wgImportFilled', { fields: matchedFields.join(', ') })
  pushToast(t('peers.wgImportToast', { count: matchedFields.length }), 'ok')
}

function clearWireGuardImport() {
  wgImportText.value = ''
  wgImportNotice.value = ''
}

function openEditForm(peer) {
  formMode.value = 'edit'
  editingPeer.value = peer
  formError.value = ''
  form.nodeId = peer.nodeId
  form.asn = String(peer.asn)
  form.localWgPort = peer.localWgPort ? String(peer.localWgPort) : ''
  form.wgPubKey = peer.wgPubKey || ''
  form.wgEndpoint = peer.wgEndpoint || ''
  form.persistentKeepalive = peer.persistentKeepalive ?? 25
  form.mtu = peer.mtu ?? 1420
  form.ipv4 = peer.ipv4 || ''
  form.ipv6 = peer.ipv6 || ''
  form.linkLocalIpv6 = peer.linkLocalIpv6 || ''
  form.mpBgp = Boolean(peer.mpBgp)
  form.extendedNextHop = Boolean(peer.extendedNextHop)
  showForm.value = true
}

function closeForm() {
  showForm.value = false
  editingPeer.value = null
  formError.value = ''
}

// 提交新建或更新 Peer 请求并回显远端部署结果.
async function submitPeerForm() {
  formError.value = ''
  deployNotice.value = null
  if (formMode.value === 'create' && !isAdmin.value) {
    const allowed = userAsns.value.some((item) => String(item.asn) === String(form.asn))
    if (!allowed) {
      formError.value = t('peers.validationSelectAsn')
      return
    }
  }
  if (!form.ipv4 && !form.ipv6 && !form.linkLocalIpv6) {
    formError.value = t('peers.validationTunnelAddr')
    return
  }
  const parsedMtu =
    form.mtu === '' || form.mtu === null || form.mtu === undefined ? 1420 : Number(form.mtu)
  if (!Number.isInteger(parsedMtu) || (parsedMtu !== 0 && (parsedMtu < 1280 || parsedMtu > 9000))) {
    formError.value = t('peers.validationMtu')
    return
  }

  submitting.value = true
  try {
    if (formMode.value === 'create') {
      const createPayload = {
        nodeId: Number(form.nodeId),
        asn: form.asn,
        wgPubKey: form.wgPubKey,
        wgEndpoint: form.wgEndpoint,
        persistentKeepalive: Number(form.persistentKeepalive ?? 25),
        mtu: parsedMtu,
        ipv4: form.ipv4,
        ipv6: form.ipv6,
        linkLocalIpv6: form.linkLocalIpv6,
        mpBgp: form.mpBgp,
        extendedNextHop: form.extendedNextHop
      }
      if (isAdmin.value && String(form.localWgPort ?? '').trim() !== '') {
        const parsedPort = Number(form.localWgPort)
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          formError.value = t('peers.validationPort')
          submitting.value = false
          return
        }
        createPayload.localWgPort = parsedPort
      }
      const res = await peersApi.add(createPayload)
      const data = res.data || {}
      if (data.isPassed === false || data.deployStatus === 'awaiting_pass') {
        const selectedNode = nodes.value.find((n) => n.id === Number(form.nodeId))
        const normalizedAsn = String(form.asn || '').replace(/^as/i, '').trim()
        requestSuccessDialog.asn = normalizedAsn
        requestSuccessDialog.nodeName = selectedNode
          ? `${selectedNode.name}${selectedNode.region ? ` (${selectedNode.region})` : ''}`
          : ''
        requestSuccessDialog.ifName = data.ifName || ''
        requestSuccessDialog.allocatedPort = data.allocatedPort || null

        activePeerView.value = 'awaiting'
        deployNotice.value = {
          type: 'warn',
          title: t('peers.deployNoticeSubmitted', { ifName: data.ifName, port: data.allocatedPort }),
          output: ''
        }
        pushToast(t('peers.toastSubmitted'), 'info')
        closeForm()
        requestSuccessDialog.open = true
        await loadAll()
        return
      } else {
        activePeerView.value = 'passed'
        deployNotice.value = {
          type: data.deployStatus === 'error' ? 'error' : 'ok',
          title: t('peers.deployNoticeCreated', {
            ifName: data.ifName,
            port: data.allocatedPort,
            status: data.deployStatus
          }),
          output: data.birdCheckOutput || ''
        }
        pushToast(t('peers.toastCreated'), 'ok')
      }
    } else {
      const editPayload = {
        peerId: editingPeer.value.id,
        wgPubKey: form.wgPubKey,
        wgEndpoint: form.wgEndpoint,
        persistentKeepalive: Number(form.persistentKeepalive ?? 25),
        mtu: parsedMtu,
        ipv4: form.ipv4,
        ipv6: form.ipv6,
        linkLocalIpv6: form.linkLocalIpv6,
        mpBgp: form.mpBgp,
        extendedNextHop: form.extendedNextHop
      }
      if (isAdmin.value && String(form.localWgPort ?? '').trim() !== '') {
        const parsedPort = Number(form.localWgPort)
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          formError.value = t('peers.validationPort')
          submitting.value = false
          return
        }
        editPayload.localWgPort = parsedPort
      }
      const res = await peersApi.edit(editPayload)
      const status = res.data?.deployStatus || 'deployed'
      deployNotice.value = {
        type: status === 'error' ? 'error' : status === 'awaiting_pass' ? 'warn' : 'ok',
        title:
          status === 'awaiting_pass'
            ? t('peers.deployNoticeUpdatedPending')
            : t('peers.deployNoticeUpdated', { status }),
        output: ''
      }
      pushToast(t('peers.toastSaved'), 'ok')
    }
    closeForm()
    await loadAll()
  } catch (err) {
    formError.value = err.message || t('peers.opFailed')
  } finally {
    submitting.value = false
  }
}

function openPeerActionConfirm(action, peer) {
  confirmDialog.action = action
  confirmDialog.peer = peer
  confirmDialog.error = ''
  confirmDialog.loading = false

  const nodeLabel = peer.nodeName || t('peers.nodeFallback', { id: peer.nodeId })
  if (action === 'pass') {
    confirmDialog.title = t('peers.confirmPassTitle', { asn: peer.asn })
    confirmDialog.message = t('peers.confirmPassMessage', { asn: peer.asn, ifName: peer.ifName, node: nodeLabel })
    confirmDialog.confirmText = t('peers.confirmPassBtn')
    confirmDialog.loadingText = t('peers.confirmPassLoading')
    confirmDialog.variant = 'primary'
  } else if (action === 'sync') {
    confirmDialog.title = t('peers.confirmSyncTitle', { asn: peer.asn })
    confirmDialog.message = t('peers.confirmSyncMessage', { ifName: peer.ifName, node: nodeLabel })
    confirmDialog.confirmText = t('peers.confirmSyncBtn')
    confirmDialog.loadingText = t('peers.confirmSyncLoading')
    confirmDialog.variant = 'primary'
  } else if (action === 'suspend') {
    confirmDialog.title = t('peers.confirmSuspendTitle', { asn: peer.asn })
    confirmDialog.message = t('peers.confirmSuspendMessage', { ifName: peer.ifName, node: nodeLabel })
    confirmDialog.confirmText = t('peers.confirmSuspendBtn')
    confirmDialog.loadingText = t('peers.confirmSuspendLoading')
    confirmDialog.variant = 'danger'
  } else if (action === 'resume') {
    confirmDialog.title = t('peers.confirmResumeTitle', { asn: peer.asn })
    confirmDialog.message = t('peers.confirmResumeMessage', { ifName: peer.ifName, node: nodeLabel })
    confirmDialog.confirmText = t('peers.confirmResumeBtn')
    confirmDialog.loadingText = t('peers.confirmResumeLoading')
    confirmDialog.variant = 'primary'
  } else {
    confirmDialog.title = peer.isPassed
      ? t('peers.confirmDeleteTitle', { asn: peer.asn })
      : isAdmin.value
        ? t('peers.confirmRejectTitle', { asn: peer.asn })
        : t('peers.confirmCancelTitle', { asn: peer.asn })
    confirmDialog.message = peer.isPassed
      ? t('peers.confirmDeleteMessage', { ifName: peer.ifName, node: nodeLabel })
      : t('peers.confirmRemovePendingMessage', { asn: peer.asn, ifName: peer.ifName, node: nodeLabel })
    confirmDialog.confirmText = peer.isPassed
      ? t('peers.confirmDeleteBtn')
      : isAdmin.value
        ? t('peers.confirmRejectBtn')
        : t('peers.confirmCancelBtn')
    confirmDialog.loadingText = peer.isPassed ? t('common.deleting') : t('peers.confirmRemovingLoading')
    confirmDialog.variant = 'danger'
  }
  confirmDialog.open = true
}

function resetPeerConfirm() {
  if (confirmDialog.loading) return
  confirmDialog.open = false
  confirmDialog.action = ''
  confirmDialog.peer = null
  confirmDialog.error = ''
}

async function executePeerAction() {
  const peer = confirmDialog.peer
  const action = confirmDialog.action
  if (!peer || !action) return

  confirmDialog.loading = true
  confirmDialog.error = ''
  tableError.value = ''
  try {
    if (action === 'pass') {
      deployNotice.value = null
      const res = await peersApi.pass(peer.id)
      const data = res.data || {}
      deployNotice.value = {
        type: data.deployStatus === 'error' ? 'error' : 'ok',
        title: t('peers.deployNoticePassed', {
          asn: peer.asn,
          ifName: peer.ifName,
          port: data.allocatedPort,
          status: data.deployStatus
        }),
        output: data.birdCheckOutput || ''
      }
      pushToast(
        data.deployStatus === 'error'
          ? t('peers.toastPassedError')
          : t('peers.toastPassedOk'),
        data.deployStatus === 'error' ? 'error' : 'ok'
      )
      await loadAll()
    } else if (action === 'sync') {
      deployNotice.value = null
      const res = await peersApi.sync(peer.id)
      deployNotice.value = {
        type: 'ok',
        title: t('peers.deployNoticeSynced', { ifName: peer.ifName }),
        output: res.data?.birdCheckOutput || ''
      }
      pushToast(t('peers.toastSynced'), 'ok')
      await loadPeers()
    } else if (action === 'suspend' || action === 'resume') {
      const nextAction = action === 'suspend' ? 'suspended' : 'active'
      const res = await peersApi.toggle(peer.id, nextAction)
      const port = res.data?.allocatedPort
      pushToast(
        nextAction === 'suspended' ? t('peers.toastSuspended') : t('peers.toastResumed', { port }),
        'ok'
      )
      await loadAll()
    } else if (action === 'delete') {
      await peersApi.remove(peer.id)
      if (configPeer.value?.id === peer.id) {
        configPeer.value = null
      }
      pushToast(t('peers.toastDeleted'), 'ok')
      await loadAll()
    }
    confirmDialog.loading = false
    resetPeerConfirm()
  } catch (err) {
    confirmDialog.error = err.message || t('peers.opFailed')
    confirmDialog.loading = false
  }
}

async function openConfigPanel(peer) {
  configPeer.value = peer
  await fetchGeneratedConfig()
}

function handleConfigDialogChange(open) {
  if (!open) {
    configPeer.value = null
    configError.value = ''
    generatedConfig.value = null
  }
}

async function selectRouterType(type) {
  routerType.value = type
  await fetchGeneratedConfig()
}

async function fetchGeneratedConfig() {
  if (!configPeer.value) return
  configLoading.value = true
  configError.value = ''
  generatedConfig.value = null
  try {
    const res = await peersApi.generateConfig(configPeer.value.id, routerType.value)
    generatedConfig.value = res.data
  } catch (err) {
    configError.value = err.message || t('peers.configLoadFailed')
  } finally {
    configLoading.value = false
  }
}

async function copyText(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast(successMsg, 'ok')
  } catch {
    pushToast(t('common.clipboardCopyFailed'), 'error')
  }
}

onMounted(loadAll)
</script>

<style scoped>
.head-actions,
.row-actions,
.filter-actions,
.form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.peer-view-switcher {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 4px;
  padding: 4px;
  margin-bottom: 18px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
}

.view-tab {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-height: 34px;
  padding: 6px 14px;
  background-color: transparent;
  border: 1px solid transparent;
  border-radius: calc(var(--radius) - 1px);
  color: var(--muted);
  font-size: 0.88rem;
  font-weight: 500;
  cursor: pointer;
}

.view-tab:hover {
  color: var(--ink);
}

.view-tab.active {
  background-color: var(--surface);
  border-color: var(--line-strong);
  color: var(--signal);
}

.tab-count {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 22px;
  padding: 0 6px;
  border-radius: 999px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  font-size: 0.76rem;
  color: var(--muted);
}

.view-tab.active .tab-count {
  border-color: var(--signal);
  color: var(--signal);
}

.tab-count-warn {
  background-color: var(--warn-soft);
  border-color: #ebd0a0;
  color: var(--warn);
}

.view-tab.active .tab-count-warn {
  border-color: #ebd0a0;
  color: var(--warn);
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 12px;
  margin-bottom: 18px;
}

.filter-field {
  min-width: 200px;
  flex: 1 1 200px;
  max-width: 280px;
}

.dialog-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.addr-group {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
}

.addr-group-head {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.wg-import-box {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 12px 14px;
  background-color: var(--paper);
  border: 1px dashed var(--line-strong);
  border-radius: var(--radius);
}

.wg-import-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.wg-import-head > div {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.wg-import-body {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.wg-import-textarea {
  min-height: 112px;
  resize: vertical;
  font-size: 0.82rem;
}

.wg-import-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.check-group {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.9rem;
  cursor: pointer;
}

.block-gap {
  margin-bottom: 16px;
}

.strong-cell {
  font-weight: 600;
}

.sub-cell {
  font-size: 0.8125rem;
}

.sub-lines {
  font-size: 0.825rem;
  line-height: 1.45;
}

.tag-stack {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.badge-danger {
  border-color: #f3c4c0;
  background-color: var(--danger-soft);
  color: var(--danger);
}

.btn-compact {
  min-height: 32px;
  padding: 0 10px;
  font-size: 0.825rem;
}

.empty-state {
  padding: 28px 0;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
}

.empty-title {
  font-weight: 600;
  margin-bottom: 4px;
}

.sub-tabs {
  display: flex;
  gap: 4px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 16px;
}

.sub-tab {
  padding: 8px 14px;
  background: none;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--muted);
  font-weight: 500;
  cursor: pointer;
}

.sub-tab.active {
  color: var(--signal);
  border-bottom-color: var(--signal);
}

.config-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.code-block-wrap {
  border: 1px solid var(--line);
  border-radius: var(--radius);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 12px;
  background-color: var(--paper);
  border-bottom: 1px solid var(--line);
  font-size: 0.85rem;
  font-weight: 500;
}

.code-plate {
  margin: 0;
  padding: 14px;
  background-color: var(--plate);
  color: var(--plate-text);
  font-size: 0.82rem;
  line-height: 1.5;
  overflow-x: auto;
  flex: 1;
}

.inline-pre {
  margin: 8px 0 0;
  padding: 8px 10px;
  background-color: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  font-size: 0.8rem;
  white-space: pre-wrap;
  overflow-x: auto;
}

.request-success-body {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.success-summary {
  margin: 0;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
}

.summary-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 2px;
  border-bottom: 1px solid var(--line);
  font-size: 0.88rem;
}

.summary-row:last-child {
  border-bottom: none;
}

.summary-row dt {
  color: var(--muted);
}

.summary-row dd {
  margin: 0;
  font-weight: 500;
}

.promo-footnote {
  margin: 0;
  font-size: 0.78rem;
  line-height: 1.5;
  color: var(--muted);
  word-break: break-all;
}

@media (max-width: 820px) {
  .grid-2,
  .grid-3,
  .config-grid {
    grid-template-columns: 1fr;
  }
}
</style>
