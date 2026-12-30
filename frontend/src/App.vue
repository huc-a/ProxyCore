<script setup lang="ts">
import { ref, nextTick, computed, onMounted, onUnmounted, watch } from 'vue'
import {
  NButton,
  NInput,
  NInputNumber,
  NSelect,
  NModal,
  NSwitch,
  NConfigProvider,
  NCheckbox,
  NPopconfirm,
  NPagination,
  zhCN,
} from 'naive-ui'
import {
  Cable,
  Rss,
  Network,
  Layers3,
  Waypoints,
  Plus,
  KeyRound,
  Copy,
  Pencil,
  Tag,
  Trash2,
  ArrowRight,
  ShieldCheck,
  Search,
  Activity,
  Terminal,
  PlugZap,
  LockKeyhole,
  Server,
  Check,
  X,
  Square,
  Play,
  Link2,
  Eye,
  EyeOff,
  ScanLine,
  LoaderCircle,
  RotateCw,
  CircleStop,
} from 'lucide-vue-next'
import {
  api,
  blank,
  residential,
  type NodeInfo,
  type LiveRoute,
  type Route,
  type LinkReport,
  type Snapshot,
  type Sub,
} from './api'
const theme = {
  common: {
    primaryColor: '#275FE5',
    primaryColorHover: '#1C50CD',
    primaryColorPressed: '#1642AC',
    borderRadius: '8px',
    fontFamily: '"Segoe UI","Microsoft YaHei UI",sans-serif',
    heightMedium: '36px',
  },
}
const page = ref(0),
  search = ref(''),
  modal = ref(''),
  busy = ref(false),
  loading = ref(true)
const state = ref<Snapshot>({ Nodes: [], Routes: [], Subscriptions: [] })
const note = ref(''),
  failure = ref(false),
  error = ref(''),
  fatal = ref('')
const checked = ref<number[]>([])
const batchError = ref<string[]>([])
const work = ref('')
const links = ref(''),
  fallback = ref(''),
  reveal = ref(false),
  parsing = ref(false)
const report = ref<LinkReport | null>(null)
const oneSSH = computed(() => report.value?.Rows.length === 1 && report.value.Rows[0].VerifySSH)
const linkMode = ref(false)
let timer = 0,
  toast = 0,
  seq = 0
function notify(s: string, bad = false) {
  note.value = s
  failure.value = bad
  clearTimeout(toast)
  toast = window.setTimeout(() => (note.value = ''), 4200)
}
async function refresh() {
  const i = ++seq
  try {
    const data = await api.State()
    if (i === seq) {
      state.value = data
      fatal.value = ''
    }
  } catch (e) {
    fatal.value = String(e)
  } finally {
    loading.value = false
  }
}
onMounted(() => {
  refresh()
  timer = window.setInterval(refresh, 1000)
})
onUnmounted(() => {
  clearInterval(timer)
  clearTimeout(toast)
})
const tabs = [
  { name: '端口管理', icon: Cable },
  { name: '入口节点', icon: Server },
  { name: '住宅代理', icon: Layers3 },
  { name: '订阅管理', icon: Rss },
]
const count = computed(() => [
  state.value.Routes.length,
  state.value.Nodes.filter((n) => !residential(n)).length,
  state.value.Nodes.filter(residential).length,
  state.value.Subscriptions.length,
])
const running = computed(() => state.value.Routes.filter((r) => r.Running))
const connections = computed(() => running.value.reduce((sum, r) => sum + r.Active, 0))
const match = (...v: (string | number)[]) =>
  v.join(' ').toLowerCase().includes(search.value.trim().toLowerCase())
const nodeIndex = computed(() => new Map(state.value.Nodes.map((n) => [n.Name, n])))
const node = (name: string) => nodeIndex.value.get(name)
const displayName = (name: string) => node(name)?.Alias || name
const ports = computed(() =>
  state.value.Routes.filter((r) =>
    match(
      r.Port,
      r.Alias,
      r.Entry,
      displayName(r.Entry),
      r.Exit,
      displayName(r.Exit),
      r.Check.IP,
      r.Check.Country,
    ),
  ).sort((a, b) => a.Port - b.Port),
)
const sourceGroup = ref<string | null>(null)
const sourceOptions = computed(() => [
  { label: '手动节点', value: '' },
  ...state.value.Subscriptions.map(s => ({label: s.Name, value: s.Name})),
])
watch(sourceOptions, opts => {
  if (!opts.some(o => o.value === sourceGroup.value)) sourceGroup.value = null
})
const nodes = computed(() =>
  state.value.Nodes.filter(
    (n) => residential(n) === (page.value === 2) && (page.value !== 1 || sourceGroup.value === null || n.Source === sourceGroup.value) && match(n.Name, n.Alias, n.Host, n.Kind, n.Port, n.Source),
  ),
)
const asOption = (n: NodeInfo) => ({
  label: (n.Alias ? n.Alias + ' · ' : '') + n.Name + ' · ' + n.Kind.toUpperCase(),
  value: n.Name,
})
const entries = computed(() => sourceOptions.value.map(s => ({
  type: 'group' as const, key: 'group:'+s.value, label: s.label,
  children: state.value.Nodes.filter(n => n.Source === s.value).map(asOption),
})).filter(g => g.children.length)),
  exits = computed(() => state.value.Nodes.filter(residential).map(asOption))
const sshKinds = [
  { value: 'ssh', label: 'SSH' },
  { value: 'vless', label: 'VLESS' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'vmess', label: 'VMess' },
  { value: 'shadowsocks', label: 'Shadowsocks' },
]
const resKinds = ['socks5', 'http', 'https'].map((value) => ({ value, label: value.toUpperCase() }))
const n = ref<NodeInfo>(blank()),
  edit = ref(false),
  accepted = ref(false)
const r = ref<Route>({ Alias: '', Entry: '', Exit: '', Port: 12801, NoReconnect: false }),
  old = ref(0)
const isSSH = computed(() => n.value.Kind === 'ssh')
const sub = ref({ name: '', url: '', resolver: '', hours: 24, edit: false, keep: true })
const feeds = computed(() => state.value.Subscriptions.filter((s) => match(s.Name, s.Domain)))
// Filter and sort the full list before selecting the rows for the current page.
const sizeOptions = [5, 10, 20, 50, 100].map((value) => ({ value, label: value + ' 条 / 页' }))
const sizeKey = 'proxycore.pageSize'
function readPageSize() {
  try {
    const size = Number(localStorage.getItem(sizeKey))
    if (sizeOptions.some((o) => o.value === size)) return size
  } catch {
    /* The WebView may have storage disabled. */
  }
  return 10
}
const pageSize = ref(readPageSize())
const currentPage = ref(1)
const totalRows = computed(() =>
  page.value === 0 ? ports.value.length : page.value === 3 ? feeds.value.length : nodes.value.length,
)
const lastPage = computed(() => Math.max(1, Math.ceil(totalRows.value / pageSize.value)))
const offset = computed(() => (currentPage.value - 1) * pageSize.value)
function pageRows<T>(rows: T[]) {
  return rows.slice(offset.value, offset.value + pageSize.value)
}
const visiblePorts = computed(() => pageRows(ports.value))
const visibleNodes = computed(() => pageRows(nodes.value))
const checkedNodes = ref<string[]>([])
const submittingNodes = ref(false)
const selectedNodes = computed(() =>
  visibleNodes.value.filter(n => checkedNodes.value.includes(n.Name)),
)
const pendingNodes = computed(() =>
  selectedNodes.value.filter(n => !state.value.NodeChecks?.[n.Name]?.Busy),
)
function selectNode(name: string, event: Event) {
  if ((event.target as HTMLInputElement).checked) {
    if (!checkedNodes.value.includes(name)) checkedNodes.value.push(name)
  } else {
    checkedNodes.value = checkedNodes.value.filter(n => n !== name)
  }
}
function selectNodePage(event: Event) {
  checkedNodes.value = (event.target as HTMLInputElement).checked
    ? visibleNodes.value.map(n => n.Name)
    : []
}
async function probeSelectedNodes() {
  if (submittingNodes.value || !pendingNodes.value.length) return
  submittingNodes.value = true
  try {
    const results = await Promise.allSettled(pendingNodes.value.map(n => api.ProbeNode(n.Name)))
    const failed = results.filter(r => r.status === 'rejected').length
    notify('已提交 ' + (results.length - failed) + ' 个节点检测' + (failed ? '，' + failed + ' 个提交失败' : ''), !!failed)
    await refresh()
  } finally {
    submittingNodes.value = false
  }
}
const visibleFeeds = computed(() => pageRows(feeds.value))
watch(pageSize, (size) => {
  try {
    localStorage.setItem(sizeKey, String(size))
  } catch {
    /* Keep the choice for this session. */
  }
})
watch(lastPage, (last) => {
  if (currentPage.value > last) currentPage.value = last
})
function openSub(item?: Sub, url = '', remove = false) {
  resetLinks()
  sub.value = { name: item?.Name || '', url, resolver:item?.ECHResolver || '', hours: item?.Hours ?? 24, edit: !!item, keep: true }
  open(remove ? 'remove' : 'sub')
}
function viewSource(name: string) {
  page.value = 1
  nextTick(() => {
    search.value = ""; sourceGroup.value = name
  })
}
function saveSub() {
  const { name, url, hours, edit } = sub.value
  run(
    async () => {
      await api.SaveSubscriptionDNS(name, url, hours, edit, sub.value.resolver)
      page.value = 3
      search.value = ''
    },
    edit ? '订阅已保存' : '订阅已导入，可在入口节点中创建端口',
    true,
  )
}
const subscriptionLink = computed(() => !fallback.value && /^https:\/\/\S+$/i.test(links.value.trim()))
const keyPicker = ref<HTMLInputElement>()
const security = ref('tls')
const choices = (list: string[]) => list.map((value) => ({ value, label: value }))
function updateSecurity(s: string) {
  security.value = s
  const x = n.value
  x.TLS = s === 'tls'
  if (s !== 'reality') {
    x.PublicKey = x.ShortID = x.SpiderX = ''
  }
  if (s === 'reality' && !x.ClientFP) x.ClientFP = 'chrome'
  if (s !== 'tls') x.ALPN = ''
  if (s === 'none') {
    x.Flow = x.ClientFP = x.SNI = ''
  }
}
function changeNetwork(net: string) {
  const x = n.value
  x.Network = net
  if (net !== 'tcp') x.Flow = ''
  if (net !== 'grpc') {
    x.MultiMode = false
    x.ServiceName = x.Authority = ''
  }
  if (net === 'ws' || net === 'httpupgrade') {
    if (security.value === 'reality') updateSecurity('tls')
    if (!x.Path) x.Path = '/'
  } else {
    x.Path = x.WSHost = ''
  }
}
async function loadKey(e: Event) {
  const input = e.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  const dest = n.value
  input.value = ''
  dest.Secret = ''
  dest.Passphrase = ''
  error.value = ''
  if (file.size > 65536) {
    error.value = '私钥文件不能超过 64 KB'
    return
  }
  try {
    const text = await file.text()
    if (dest === n.value && dest.KeyAuth) dest.Secret = text
  } catch {
    error.value = '无法读取私钥文件'
  }
}
async function testNode(name: string) {
  try {
    await api.ProbeNode(name)
    await refresh()
  } catch (e) {
    notify(String(e), true)
  }
}
function chooseMode(paste: boolean) {
  linkMode.value = paste
  error.value = ''
}
function resetLinks() {
  sub.value.url = ''
  links.value = ''
  reveal.value = false
  report.value = null
  parsing.value = false
}
watch([links, fallback, linkMode, modal], ([text, kind, mode, current], _, invalidate) => {
  report.value = null
  parsing.value = false
  if (current !== 'node' || !mode) return
  error.value = ''
  if (!text.trim() || subscriptionLink.value) return
  parsing.value = true
  let active = true
  const id = setTimeout(async () => {
    try {
      const data = await api.PreviewLinks(text, kind)
      if (active) report.value = data
    } catch (e) {
      if (active) error.value = String(e)
    } finally {
      if (active) parsing.value = false
    }
  }, 230)
  invalidate(() => {
    active = false
    clearTimeout(id)
  })
})
function importLinks() {
  if (oneSSH.value) {
    run(async () => {
      n.value = await api.ReadSSHLink(links.value.trim())
      accepted.value = false
      linkMode.value = false
      resetLinks()
    })
    return
  }
  run(
    async () => {
      const result = await api.ImportLinks(links.value, fallback.value)
      page.value = fallback.value ? 2 : 1
      search.value = ''
      notify('已添加 ' + result.Added + ' 条，跳过 ' + result.Duplicates + ' 条重复配置')
    },
    '',
    true,
  )
}
function open(which: string) {
  error.value = ''
  modal.value = which
}
function close() {
  if (busy.value) return
  resetLinks()
  modal.value = ''
  n.value = blank()
}
function addNode(kind: string, item?: NodeInfo, manual = false) {
  resetLinks()
  fallback.value = kind === 'socks5' ? 'socks5' : ''
  linkMode.value = !manual && !item
  edit.value = !!item
  n.value = item
    ? { ...item }
    : { ...blank(), Kind: kind, Port: kind === 'ssh' ? 22 : kind === 'socks5' ? 1080 : 443 }
  security.value = n.value.PublicKey ? 'reality' : n.value.TLS ? 'tls' : 'none'
  accepted.value = !!item
  open('node')
}
function changeType(kind: string) {
  n.value = {
    ...blank(),
    Kind: kind,
    Name: n.value.Name,
    Host: n.value.Host,
    Port: ({ ssh: 22, socks5: 1080, http: 8080 } as Record<string, number>)[kind] || 443,
  }
  security.value = 'tls'
  if (kind === 'shadowsocks') {
    n.value.Cipher = 'aes-256-gcm'
    changeNetwork('tcp')
    updateSecurity('none')
  }
  if (kind === 'vmess') n.value.Cipher = 'auto'
  accepted.value = false
}
function resetPin() {
  n.value.Fingerprint = ''
  accepted.value = false
}
const poolFields = [
 {key:'Peers',other:'Backups',label:'其他主用节点（按延迟择优）'},
 {key:'Backups',other:'Peers',label:'备用节点（主用不可用时使用）'},
] as const
function addRoute(row?: LiveRoute, entry = '') {
  old.value = row?.Port || 0
  let p = 12801
  while (state.value.Routes.some((v) => v.Port === p)) p++
  r.value = row
    ? { Peers:row.Peers,Backups:row.Backups,Alias: row.Alias, Port: row.Port, Entry: row.Entry, Exit: row.Exit, NoReconnect: row.NoReconnect }
    : { Alias: '', Port: p, Entry: entry || state.value.Nodes[0]?.Name || '', Exit: '', NoReconnect: false }
  open('route')
}
async function run(job: () => Promise<unknown>, msg = '', dismiss = false) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await job()
    if (dismiss) {
      resetLinks()
      modal.value = ''
      n.value = blank()
    }
    if (msg) notify(msg)
    await refresh()
  } catch (e) {
    if (modal.value) error.value = String(e)
    else notify(String(e), true)
  } finally {
    busy.value = false
  }
}
async function fingerprint() {
  const { Host, Port, User } = n.value
  await run(async () => {
    const fp = await api.SSHFingerprint(Host, Port, User)
    if (n.value.Host === Host && n.value.Port === Port && n.value.User === User) {
      n.value.Fingerprint = fp
      accepted.value = false
    }
  })
}
async function saveNode() {
  const form = { ...n.value }
  form.Name = form.Name.trim() || form.Kind.toUpperCase() + ' · ' + form.Host + ':' + form.Port
  if (security.value === 'reality' && !form.PublicKey) {
    error.value = '请输入 REALITY 公钥'
    return
  }
  if (isSSH.value && !accepted.value) {
    error.value = '请获取指纹并核对后确认'
    return
  }
  await run(
    async () => {
      await api.SaveNode(form, edit.value)
      page.value = residential(form) ? 2 : 1
    },
    '节点已保存',
    true,
  )
}
function toggle(row: LiveRoute) {
  run(
    () => (row.Running ? api.Stop(row.Port) : api.Start(row.Port)),
    row.Running ? '已停止监听' : '正在监听 127.0.0.1:' + row.Port,
  )
}
const checking = computed(() => state.value.Routes.filter((t) => t.Check.Busy).length)
const measured = computed(() => state.value.Routes.filter((t) => t.Check.IP).length)
const regions = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
function region(code: string) {
  return /^[A-Z]{2}$/.test(code) ? regions.of(code) || code : ''
}
function probe(port: number) {
  run(() => api.Probe(port))
}
const names = ref({ port: 0, alias: '', nodes: [] as { key: string; label: string; alias: string }[] })
function nameField(key: string) {
  const item = node(key)
  return {
    key,
    label: item && residential(item) ? '住宅代理别名' : '入口节点别名',
    alias: item?.Alias || '',
  }
}
function editNames(row: LiveRoute) {
  names.value = {
    port: row.Port,
    alias: row.Alias,
    nodes: [row.Entry, row.Exit].filter(Boolean).map(nameField),
  }
  open('names')
}
function editNodeAlias(key: string) {
  names.value = { port: 0, alias: '', nodes: [nameField(key)] }
  open('names')
}
function saveNames() {
  const { port, alias, nodes } = names.value
  run(
    () => api.SaveNames(port, alias, Object.fromEntries(nodes.map((n) => [n.key, n.alias]))),
    '名称已保存',
    true,
  )
}
function saveRoute() {
  run(
    async () => {
      await api.SaveRoute(old.value, r.value)
      page.value = 0
      search.value = ''
    },
    '端口已保存，打开右侧开关即可启动',
    true,
  )
}
const selected = computed(() => visiblePorts.value.filter((row) => checked.value.includes(row.Port)))
const targets = computed(() => (selected.value.length ? selected.value : ports.value))
const allChecked = computed(
  () => visiblePorts.value.length > 0 && selected.value.length === visiblePorts.value.length,
)
const scope = computed(() => (selected.value.length ? '所选' : search.value.trim() ? '筛选结果' : '全部'))
const startable = computed(() => targets.value.filter((r) => !r.Running && !r.Starting))
const stoppable = computed(() => targets.value.filter((r) => r.Running && !r.Starting))
function selectAll(event: Event) {
  checked.value = (event.target as HTMLInputElement).checked ? visiblePorts.value.map((r) => r.Port) : []
}
async function setListeners(start: boolean) {
  if (busy.value) return
  const tasks = (start ? startable : stoppable).value.map((t) => t.Port)
  if (!tasks.length) return
  const action = start ? '启动' : '停止'
  busy.value = true
  const errors: string[] = []
  let finished = 0
  let index = 0
  work.value = action + '中 0/' + tasks.length
  async function worker() {
    while (index < tasks.length) {
      const port = tasks[index++]
      try {
        if (start) await api.Start(port)
        else await api.Stop(port)
      } catch (e) {
        errors.push(port + ' · ' + String(e))
      }
      work.value = action + '中 ' + ++finished + '/' + tasks.length
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(tasks.length, 3) }, worker))
    await refresh()
    batchError.value = errors
    notify(
      '已' +
        action +
        ' ' +
        (finished - errors.length) +
        ' 个端口' +
        (errors.length ? '，失败 ' + errors.length + ' 个' : ''),
      !!errors.length,
    )
  } finally {
    busy.value = false
    work.value = ''
  }
}
const listBody = ref<HTMLDivElement>()
watch([search, page, pageSize, sourceGroup], () => {
  currentPage.value = 1
})
watch([search, page, pageSize, currentPage, sourceGroup], () => {
  checkedNodes.value = []
  listBody.value?.scrollTo(0, 0)
  checked.value = []
})
watch(visiblePorts, (list) => {
  const shown = new Set(list.map((t) => t.Port))
  checked.value = checked.value.filter((p) => shown.has(p))
})
function copy(p: number) {
  run(async () => {
    if (!(await window.runtime.ClipboardSetText('127.0.0.1:' + p))) throw Error('复制失败')
  }, '已复制本地地址')
}
watch(page, () => (search.value = ''))
</script>

<template>
  <n-config-provider :theme-overrides="theme" :locale="zhCN">
    <div class="shell">
      <aside>
        <div class="brand">
          <img class="brandmark" src="/proxycore.svg" alt="" />
          ProxyCore
        </div>
        <small>代理工作区</small>
        <button v-for="(tab, i) in tabs" :key="i" :class="{ selected: page === i }" @click="page = i">
          <component :is="tab.icon" />{{ tab.name }}<b>{{ count[i] }}</b>
        </button>
        <div class="version">
          <button :disabled="busy" title="重启程序，恢复已开启的端口" @click="run(() => api.Restart(), '')">
            <RotateCw :size="15" />重启程序
          </button>
          ProxyCore · v0.5.1
        </div>
      </aside>
      <main>
        <header>
          <div>
            <h1>{{ tabs[page].name }}</h1>
            <p>
              {{
                [
                  '管理本地 HTTP 和 SOCKS5 端口及转发路径',
                  '管理 SSH、VLESS、Trojan、VMess 和 Shadowsocks',
                  '配置可独立使用或接在入口后的代理',
                  '从链接同步入口节点，自动更新仅在程序运行时执行',
                ][page]
              }}
            </p>
          </div>
          <template v-if="page === 0 && count[0]">
            <n-button :disabled="busy || !startable.length" @click="setListeners(true)"
              ><Play :size="14" />{{ scope === '全部' ? '全部启动' : '启动' + scope }}</n-button
            >
            <n-button :disabled="busy || !stoppable.length" @click="setListeners(false)"
              ><Square :size="14" />{{ scope === '全部' ? '全部停止' : '停止' + scope }}</n-button
            >
          </template>
          <n-button v-if="page === 1" :disabled="!!fatal || busy" @click="openSub()"
            ><Rss />添加订阅</n-button
          >
          <n-button v-if="page === 3" type="primary" :disabled="!!fatal || busy" @click="openSub()"
            ><Plus />添加订阅</n-button
          >
          <n-button
            v-else
            type="primary"
            :disabled="!!fatal || busy"
            @click="page === 0 && count[1] + count[2] ? addRoute() : addNode(page === 2 ? 'socks5' : 'ssh')"
            ><Plus />{{
              page === 0 && count[1] + count[2] ? '新建端口' : page === 2 ? '添加代理' : '添加节点'
            }}</n-button
          >
        </header>
        <div class="summary">
          <div>
            <i class="teal"><Activity /></i>
            <section>
              监听中<strong
                >{{ running.length }} <em>/ {{ count[0] }}</em></strong
              >
            </section>
          </div>
          <div>
            <i><Network /></i>
            <section>
              活跃连接<strong>{{ connections }}</strong>
            </section>
          </div>
          <div>
            <i class="purple"><Server /></i>
            <section>
              入口节点<strong>{{ count[1] }}</strong>
            </section>
          </div>
          <div>
            <i class="gold"><Layers3 /></i>
            <section>
              住宅代理<strong>{{ count[2] }}</strong>
            </section>
          </div>
        </div>
        <div v-if="fatal" class="alert">{{ fatal }}</div>
        <article v-else>
          <div class="tools">
            <h2>{{ ['本地端口', '节点列表', '代理列表', '订阅来源'][page] }}</h2>
            <template v-if="page === 0 && count[0]">
              <span v-if="work" class="meter">{{ work }}</span>
              <button v-else-if="selected.length" class="selection" title="清除选择" @click="checked = []">
                已选 {{ selected.length }} 个<X />
              </button>
              <span v-else class="meter" aria-live="polite">{{
                checking ? checking + ' 条检测中' : measured ? measured + ' 条已测通' : ''
              }}</span>
              <n-button
                v-if="checking"
                size="small"
                :disabled="busy"
                @click="run(() => api.CancelChecks(), '已取消剩余检测')"
                ><CircleStop />取消检测</n-button
              >
              <n-button
                v-else
                type="primary"
                secondary
                size="small"
                :disabled="busy"
                title="通过全部线路检测出口及 HTTPS 延迟，未启动的线路只临时连接"
                @click="probe(0)"
                ><ScanLine />检测全部</n-button
              >
            </template>
            <n-button v-if="page === 1 || page === 2" type="primary" secondary size="small"
              :disabled="submittingNodes || !pendingNodes.length" @click="probeSelectedNodes">
              <ScanLine />检测所选{{ selectedNodes.length ? '（' + selectedNodes.length + '）' : '' }}
            </n-button>
            <n-select v-if="page === 1" v-model:value="sourceGroup" clearable filterable placeholder="全部分组" :options="sourceOptions" size="small" style="width: 180px" />
            <n-input
              v-model:value="search"
              clearable
              :placeholder="
                page === 3 ? '搜索订阅名称或域名' : page ? '搜索名称、协议或地址' : '搜索名称、端口或 IP'
              "
              style="width: 218px"
              size="small"
              ><template #prefix><Search :size="15" color="#8c96a6" /></template
            ></n-input>
          </div>
          <div v-if="!page && batchError.length" class="batch-alert">
            <button title="关闭" @click="batchError = []"><X /></button>
            <div v-for="msg in batchError" :key="msg">{{ msg }}</div>
          </div>
          <div class="list-scroll" ref="listBody">
            <div v-if="loading" class="empty">正在读取本地数据…</div>
            <div v-else-if="!totalRows" class="empty">
              <template v-if="search"
                ><Search />
                <h3>没有匹配项</h3>
                <n-button @click="search = ''">清空搜索</n-button></template
              >
              <template v-else-if="page === 3"
                ><i><Rss /></i>
                <h3>还没有订阅</h3>
                <p>粘贴 HTTPS 订阅链接，批量导入并定期更新入口节点。</p>
                <n-button type="primary" @click="openSub()"><Plus />添加订阅</n-button></template
              >
              <template v-else-if="!page && !state.Nodes.length">
                <div class="diagram">
                  <i><Terminal /></i><span></span><i class="center"><Waypoints /></i><span></span
                  ><i><PlugZap /></i>
                </div>
                <h3>建立第一条代理连接</h3>
                <p>粘贴节点链接或添加 SSH 服务器，再为应用分配本地端口。</p>
                <div class="actions">
                  <n-button type="primary" @click="addNode('ssh', undefined, true)"
                    ><KeyRound />添加 SSH 节点</n-button
                  ><n-button @click="addNode('ssh')"><Link2 />粘贴链接</n-button>
                </div>
              </template>
              <template v-else
                ><i><Cable /></i>
                <h3>{{ ['还没有本地端口', '还没有入口节点', '还没有住宅代理'][page] }}</h3>
                <n-button type="primary" @click="page ? addNode(page === 1 ? 'ssh' : 'socks5') : addRoute()"
                  ><Plus />{{ ['新建端口', '添加节点', '添加代理'][page] }}</n-button
                ></template
              >
            </div>
            <table v-else-if="page === 0" class="routes">
              <thead>
                <tr>
                  <th>
                    <div class="port-head">
                      <input
                        type="checkbox"
                        aria-label="全选本页端口"
                        title="全选本页端口，翻页后清空勾选"
                        :disabled="busy"
                        :checked="allChecked"
                        :indeterminate="selected.length > 0 && !allChecked"
                        @change="selectAll"
                      />本地端口
                    </div>
                  </th>
                  <th>线路名称 / 转发路径</th>
                  <th>出口 IP / 地区</th>
                  <th title="代理连接、TLS 握手及检测请求总耗时">HTTPS 延迟</th>
                  <th>监听</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="row in visiblePorts"
                  :key="row.Port"
                  :class="{ picked: checked.includes(row.Port) }"
                >
                  <td>
                    <div class="inline">
                      <input
                        type="checkbox"
                        :aria-label="'选择端口 ' + row.Port"
                        :disabled="busy"
                        v-model="checked"
                        :value="row.Port"
                      />
                      <span class="dot" :class="{ on: row.Running, offline: !!row.SSHStatus }"></span
                      ><code>{{ row.Port }}</code
                      ><button title="复制地址" @click="copy(row.Port)"><Copy /></button>
                    </div>
                  </td>
                  <td>
                    <button
                      class="route-label"
                      :disabled="busy"
                      :aria-label="'自定义名称 ' + row.Port"
                      :title="
                        '自定义名称 · ' +
                        (row.Alias ? row.Alias + ' / ' : '') +
                        row.Entry +
                        (row.Exit ? ' → ' + row.Exit : '')
                      "
                      @click="editNames(row)"
                    >
                      <span v-if="row.Alias" class="route-alias">{{ row.Alias }}</span>
                      <span v-else class="chain"
                        ><span>{{ displayName(row.Entry) }}</span
                        ><template v-if="row.Exit"
                          ><ArrowRight /><span>{{ displayName(row.Exit) }}</span></template
                        ></span
                      >
                      <Tag />
                    </button>
                    <small class="path-detail" :title="row.Entry + (row.Exit ? ' → ' + row.Exit : '')">
                      <span v-if="row.Alias"
                        >{{ displayName(row.Entry) }}{{ row.Exit ? ' → ' + displayName(row.Exit) : '' }} ·
                      </span>
                      {{ node(row.Entry)?.Kind.toUpperCase()
                      }}{{ row.Exit ? ' → ' + node(row.Exit)?.Kind.toUpperCase() : '' }}
                    </small>
                    <small v-if="row.RestoreError" class="check-error">恢复失败：{{ row.RestoreError }}</small>
                    <small v-if="row.Peers || row.Backups">自动择优 · {{ row.SelectedNode ? displayName(row.SelectedNode) : '等待连接' }}</small>
                    <small v-if="row.RestartNeeded" class="check-error">订阅已更新，重启端口后生效</small>
                    <small v-if="row.SSHStatus" class="check-error" :title="row.SSHStatus">{{
                      row.SSHStatus
                    }}</small>
                    <small v-else-if="row.Reconnects" class="recovered">已重连 {{ row.Reconnects }} 次</small>
                    <small v-else-if="row.NoReconnect"> · 重连关</small>
                  </td>
                  <td class="exit-cell">
                    <template v-if="row.Check.IP">
                      <code :title="row.Check.IP">{{ row.Check.IP }}</code>
                      <small :title="row.Check.Source"
                        >{{ region(row.Check.Country) || row.Check.Source }} · {{ row.Check.At }}</small
                      >
                    </template>
                    <div v-else-if="row.Check.Busy" class="testing">
                      <LoaderCircle class="spin" />{{ row.Check.Message }}
                    </div>
                    <template v-else-if="row.Check.Message"
                      ><div class="check-error" :title="row.Check.Message">{{ row.Check.Message }}</div>
                      <small>{{ row.Check.At }}</small></template
                    >
                    <small v-else>尚未检测</small>
                  </td>
                  <td>
                    <span
                      v-if="row.Check.IP"
                      class="delay"
                      :class="{ slow: row.Check.Millis >= 3000 }"
                      :title="'通过 ' + row.Check.Source + ' 的 HTTPS 请求总耗时'"
                      >{{ row.Check.Millis }} ms</span
                    >
                    <em v-else>—</em>
                  </td>
                  <td :title="row.NoReconnect ? '自动重连关闭' : '自动重连开启'">
                    <n-switch
                      :aria-label="`监听端口 ${row.Port}`"
                      :value="row.Running"
                      :loading="row.Starting"
                      :disabled="busy"
                      @update:value="toggle(row)"
                    />
                  </td>
                  <td>
                    <div class="inline">
                      <button
                        class="check-btn"
                        :aria-label="'检测端口 ' + row.Port"
                        title="检测出口 IP 和延迟"
                        :disabled="busy || row.Starting || row.Check.Busy"
                        @click="probe(row.Port)"
                      >
                        <ScanLine />
                      </button>
                      <button title="编辑端口" :disabled="row.Running || busy" @click="addRoute(row)">
                        <Pencil /></button
                      ><n-popconfirm @positive-click="run(() => api.DeleteRoute(row.Port), '已删除端口')"
                        ><template #trigger
                          ><button title="删除" :disabled="row.Running || busy"><Trash2 /></button></template
                        >删除端口 {{ row.Port }}？</n-popconfirm
                      >
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
            <table v-else-if="page === 3" class="feedtable">
              <thead>
                <tr>
                  <th>订阅名称</th>
                  <th>节点</th>
                  <th>自动更新</th>
                  <th>上次成功 / 状态</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="s in visibleFeeds" :key="s.Name">
                  <td>
                    <div class="name">{{ s.Name }}</div>
                    <small>{{ s.Domain }}</small>
                  </td>
                  <td>
                    <n-button text type="primary" @click="viewSource(s.Name)">{{ s.Count }} 个</n-button>
                  </td>
                  <td>{{ s.Hours ? '每 ' + s.Hours + ' 小时' : '手动' }}</td>
                  <td>
                    {{ s.Last || '尚未更新'
                    }}<small :class="{ 'check-error': s.Status.startsWith('更新失败') }">{{
                      s.Updating ? '同步中…' : s.Status
                    }}</small>
                  </td>
                  <td>
                    <div class="inline">
                      <button
                        title="立即更新"
                        :disabled="s.Updating || busy"
                        @click="run(() => api.RefreshSubscription(s.Name), '订阅已更新')"
                      >
                        <RotateCw :class="{ spin: s.Updating }" />
                      </button>
                      <button title="编辑订阅" :disabled="s.Updating || busy" @click="openSub(s)">
                        <Pencil />
                      </button>
                      <button title="移除订阅" :disabled="s.Updating || busy" @click="openSub(s, '', true)">
                        <Trash2 />
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
            <table v-else>
              <thead>
                <tr>
                  <th><div class="port-head"><input type="checkbox" aria-label="全选本页节点"
                    title="全选本页节点，翻页后清空勾选"
                    :checked="visibleNodes.length > 0 && selectedNodes.length === visibleNodes.length"
                    :indeterminate="selectedNodes.length > 0 && selectedNodes.length < visibleNodes.length"
                    @change="selectNodePage" />名称</div></th>
                  <th>协议</th>
                  <th>服务器</th>
                  <th>节点检测</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="item in visibleNodes" :key="item.Name" :class="{ picked: checkedNodes.includes(item.Name) }">
                  <td>
                    <div class="inline"><input type="checkbox" :checked="checkedNodes.includes(item.Name)" @change="selectNode(item.Name, $event)"
                      :aria-label="'选择节点 ' + item.Name" /><span class="name">{{ item.Alias || item.Name }}</span></div>
                    <small v-if="item.Alias" class="name">{{ item.Name }}</small>
                    <small v-if="item.Source" class="name">订阅 · {{ item.Source }}</small>
                  </td>
                  <td>
                    <span class="tag">{{
                      item.Kind === 'shadowsocks' ? 'SS' : item.Kind.toUpperCase()
                    }}</span>
                    <small v-if="!residential(item)">{{
                      item.Kind === 'ssh'
                        ? item.KeyAuth
                          ? '私钥'
                          : '密码'
                        : (item.Network === 'grpc' ? 'gRPC' : item.Network.toUpperCase()) +
                          (item.PublicKey ? ' · REALITY' : item.TLS ? ' · TLS' : '') +
                          (item.Flow ? ' · Vision' : '')
                    }}</small>
                  </td>
                  <td>
                    <div class="name">
                      <code>{{ item.Host }}:{{ item.Port }}</code>
                    </div>
                  </td>
                  <td>
                    <template v-if="state.NodeChecks?.[item.Name]?.IP">
                      {{ state.NodeChecks[item.Name].Millis }} ms
                      <small>{{ state.NodeChecks[item.Name].IP }} {{ state.NodeChecks[item.Name].Country }}</small>
                    </template>
                    <span v-else>{{ state.NodeChecks?.[item.Name]?.Message || '—' }}</span>
                  </td>
                  <td>
                    <div class="inline">
                      <n-button text type="primary" :disabled="state.NodeChecks?.[item.Name]?.Busy" @click="testNode(item.Name)">检测</n-button>
                      <n-button text type="primary" @click="addRoute(undefined, item.Name)">建端口</n-button
                      ><button
                        title="自定义节点别名"
                        :aria-label="'自定义别名 ' + item.Name"
                        :disabled="busy"
                        @click="editNodeAlias(item.Name)"
                      >
                        <Tag /></button
                      ><button v-if="!item.Source" title="编辑" @click="addNode(item.Kind, item)">
                        <Pencil /></button
                      ><n-popconfirm
                        v-if="!item.Source"
                        @positive-click="run(() => api.DeleteNode(item.Name), '已删除节点')"
                        ><template #trigger
                          ><button title="删除"><Trash2 /></button></template
                        >确认删除此节点？</n-popconfirm
                      >
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <nav v-if="!loading && count[page]" class="pager" aria-label="列表分页">
            <span class="pager-count" aria-live="polite">
              <template v-if="totalRows"
                >第 {{ offset + 1 }}–{{ Math.min(offset + pageSize, totalRows) }} 条 · </template
              >共 {{ totalRows }} 条
            </span>
            <n-select
              class="page-size"
              size="small"
              v-model:value="pageSize"
              :options="sizeOptions"
              aria-label="每页条数"
              :disabled="busy"
            />
            <n-pagination
              size="small"
              v-model:page="currentPage"
              :page-count="lastPage"
              :page-slot="7"
              :disabled="busy"
            />
          </nav>
        </article>
        <footer><LockKeyhole />配置由当前 Windows 帐户加密保存<span>TCP · 关闭窗口后停止转发</span></footer>
      </main>
    </div>
    <n-modal :show="!!modal" :mask-closable="false" :close-on-esc="!busy" @update:show="close">
      <div class="dialog" :class="{ linkdialog: modal === 'node' && linkMode }">
        <div class="heading">
          <h2 v-if="modal === 'names'">{{ names.port ? '自定义名称 · ' + names.port : '自定义节点别名' }}</h2>
          <h2 v-else>
            {{
              modal === 'remove'
                ? '移除订阅'
                : modal === 'sub'
                  ? sub.edit
                    ? '编辑订阅'
                    : '添加订阅'
                  : modal === 'route'
                    ? old
                      ? '编辑端口'
                      : '新建端口'
                    : edit
                      ? residential(n)
                        ? '编辑住宅代理'
                        : '编辑节点'
                      : residential(n)
                        ? '添加住宅代理'
                        : '添加节点'
            }}
          </h2>
          <button @click="close"><X /></button>
        </div>
        <template v-if="modal === 'names'">
          <label v-if="names.port"
            >线路名称 · 仅此端口
            <n-input
              v-model:value="names.alias"
              :maxlength="48"
              clearable
              placeholder="例如 工作浏览器"
              :disabled="busy"
              @keydown.enter.prevent="saveNames"
            />
          </label>
          <div class="alias-fields">
            <label v-for="field in names.nodes" :key="field.key">
              <span>{{ field.label }}</span>
              <small :title="field.key">原名 · {{ field.key }}</small>
              <n-input
                v-model:value="field.alias"
                :maxlength="48"
                clearable
                placeholder="留空使用原名"
                :disabled="busy"
                @keydown.enter.prevent="saveNames"
              />
            </label>
          </div>
          <p class="alias-hint">
            节点别名会同步显示在所有使用它的端口。清空名称即可恢复默认显示，保存时不会断开连接。
          </p>
        </template>
        <template v-if="modal === 'sub'">
          <label
            >订阅名称<n-input v-model:value="sub.name" :disabled="sub.edit || busy" placeholder="如 主线路"
          /></label>
          <label
            >HTTPS 订阅链接<n-input
              v-model:value="sub.url"
              :disabled="busy"
              type="password"
              show-password-on="click"
              :input-props="{ autocomplete: 'new-password' }"
              :placeholder="sub.edit ? '留空保留现有地址' : 'https://…'"
          /></label>
          <label>ECH 查询服务（可选）<n-input v-model:value="sub.resolver" placeholder="留空使用节点配置，或填写 HTTPS DNS 地址" /></label>
          <label
            >自动更新<n-select
              v-model:value="sub.hours"
              :disabled="busy"
              :options="
                [0, 1, 6, 12, 24, 72, 168].map((value) => ({
                  value,
                  label: value ? '每 ' + value + ' 小时' : '仅手动更新',
                }))
              "
          /></label>
          <p>
            仅添加信任的订阅。支持逐行链接、Base64 和 Clash
            YAML。更新时跳过不支持的节点，已在监听的端口需重启后使用新配置。
          </p>
        </template>
        <template v-if="modal === 'remove'">
          <p>移除「{{ sub.name }}」后将停止更新。已绑定端口的节点始终保留。</p>
          <n-checkbox v-model:checked="sub.keep">同时保留未绑定端口的节点</n-checkbox>
        </template>
        <div v-if="modal === 'node' && !edit" class="method">
          <button :disabled="busy" :class="{ current: linkMode }" @click="chooseMode(true)">
            <Link2 />粘贴链接
          </button>
          <button :disabled="busy" :class="{ current: !linkMode }" @click="chooseMode(false)">
            <Pencil />手动填写
          </button>
        </div>
        <template v-if="modal === 'node' && linkMode">
          <div>
            <div class="link-head">
              <b>{{ fallback ? '住宅代理地址' : '节点链接' }} · 每行一条</b
              ><button @click="reveal = !reveal">
                <component :is="reveal ? EyeOff : Eye" />{{ reveal ? '隐藏' : '显示' }}内容
              </button>
            </div>
            <textarea
              v-model="links"
              :disabled="busy"
              aria-label="粘贴代理链接"
              class="linktext"
              :class="{ concealed: !reveal }"
              spellcheck="false"
              autocomplete="off"
              :placeholder="
                fallback
                  ? '粘贴 SOCKS5、HTTP 或 HTTPS 代理地址'
                  : '粘贴 VLESS、VMess、Trojan、SS、SSH 或 HTTPS 订阅链接'
              "
            ></textarea>
            <p v-if="fallback">支持 用户名:密码@地址:端口、地址:端口:用户名:密码、地址:端口</p>
            <p v-else-if="subscriptionLink">检测到 HTTPS 地址，可作为订阅导入。</p>
            <p v-else>自动识别协议、传输和安全参数。SSH 需单独核对主机指纹。</p>
          </div>
          <div v-if="fallback" class="link-head">
            <span>无协议前缀时使用</span
            ><n-select style="width: 146px" :options="resKinds" v-model:value="fallback" :disabled="busy" />
          </div>
          <div v-if="parsing" class="meter">正在识别…</div>
          <div v-else-if="report" class="link-preview">
            <div v-if="!oneSSH" class="totals">
              可添加 {{ report.Added }} 条　重复 {{ report.Duplicates }} 条　待修正 {{ report.Invalid }} 条
            </div>
            <div class="parsed" v-for="item in report.Rows" :key="item.Line">
              <span class="index">{{ item.Line }}</span>
              <div>
                <b>{{ item.Name || '无法识别' }}</b>
                <div v-if="item.Kind" class="detail">
                  {{ item.Kind.toUpperCase() }} · {{ item.Address }} {{ item.Transport }}
                </div>
                <small v-if="item.Problem && !oneSSH" class="badlink">{{ item.Problem }}</small>
                <small v-if="item.Ports.length">已关联端口 {{ item.Ports.join('、') }}</small>
              </div>
              <span class="result" :class="{ warn: item.Duplicate || (item.Problem && !oneSSH) }">{{
                item.Duplicate ? '重复，已跳过' : oneSSH ? '需核对' : item.Problem ? '待修正' : '可添加'
              }}</span>
            </div>
          </div>
        </template>
        <template v-else-if="modal === 'node'">
          <div class="fields">
            <label
              >节点名称<n-input
                v-model:value="n.Name"
                :disabled="edit"
                placeholder="可选，默认用协议和地址" /></label
            ><label
              >类型<n-select
                :value="n.Kind"
                :disabled="edit"
                :options="residential(n) ? resKinds : sshKinds"
                @update:value="changeType"
            /></label>
          </div>
          <div class="fields address">
            <label
              >服务器 IP 或域名<n-input
                v-model:value="n.Host"
                placeholder="server.example.com"
                @update:value="resetPin" /></label
            ><label
              >端口<n-input-number
                v-model:value="n.Port"
                :min="1"
                :max="65535"
                :show-button="false"
                @update:value="resetPin"
            /></label>
          </div>
          <div v-if="isSSH || residential(n)" class="fields" :class="{ single: !isSSH }">
            <label
              >用户名<n-input
                v-model:value="n.User"
                :placeholder="isSSH ? 'SSH 登录用户' : '可选'"
                @update:value="resetPin"
            /></label>
            <label v-if="isSSH"
              >登录方式<n-select
                :value="n.KeyAuth ? 'key' : 'password'"
                :options="[
                  { value: 'password', label: '密码' },
                  { value: 'key', label: 'SSH 私钥' },
                ]"
                @update:value="
                  (v) => {
                    n.KeyAuth = v === 'key'
                    n.Secret = ''
                    n.Passphrase = ''
                  }
                "
            /></label>
          </div>
          <div v-if="isSSH && n.KeyAuth">
            <div class="link-head">
              <b>SSH 私钥</b><n-button size="small" @click="keyPicker?.click()">读取私钥文件</n-button>
            </div>
            <input type="file" hidden ref="keyPicker" @change="loadKey" />
            <textarea
              v-model="n.Secret"
              class="linktext concealed"
              autocomplete="off"
              spellcheck="false"
              aria-label="SSH 私钥"
              :placeholder="edit ? '留空保留原私钥' : '选择文件或粘贴 OpenSSH / PEM 私钥'"
            ></textarea>
            <label
              >解锁口令<n-input
                v-model:value="n.Passphrase"
                type="password"
                show-password-on="click"
                :input-props="{ autocomplete: 'new-password' }"
                placeholder="仅加密私钥需要"
            /></label>
            <p>解锁后由 Windows 帐户加密保存私钥，不保存解锁口令。</p>
          </div>
          <div v-else>
            <label
              >{{ ['vless', 'vmess'].includes(n.Kind) ? 'UUID' : '密码'
              }}<n-input
                v-model:value="n.Secret"
                type="password"
                show-password-on="click"
                :input-props="{ autocomplete: 'new-password' }"
                :placeholder="edit ? '留空保留现有凭据' : residential(n) ? '可选' : '请输入凭据'"
            /></label>
          </div>
          <div v-if="isSSH" class="pin">
            <div class="heading">
              <b><ShieldCheck />SSH 主机指纹</b
              ><n-button size="small" :loading="busy" @click="fingerprint">{{
                n.Fingerprint ? '重新获取' : '获取指纹'
              }}</n-button>
            </div>
            <p>获取指纹时不会使用登录凭据。请与服务器控制台或管理员提供的指纹核对。</p>
            <template v-if="n.Fingerprint"
              ><code>{{ n.Fingerprint }}</code
              ><n-checkbox v-model:checked="accepted">我已核对并信任该主机指纹</n-checkbox></template
            >
          </div>
          <label v-else-if="n.Kind === 'shadowsocks'"
            >加密方式<n-select
              v-model:value="n.Cipher"
              :options="
                choices([
                  'aes-128-gcm',
                  'aes-256-gcm',
                  'chacha20-ietf-poly1305',
                  'xchacha20-ietf-poly1305',
                  '2022-blake3-aes-128-gcm',
                  '2022-blake3-aes-256-gcm',
                  '2022-blake3-chacha20-poly1305',
                ])
              "
          /></label>
          <template v-else-if="!residential(n)">
            <label v-if="n.Kind === 'vmess'"
              >VMess 加密方式<n-select
                v-model:value="n.Cipher"
                :options="choices(['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'])"
            /></label>
            <div class="fields">
              <label
                >传输方式<n-select
                  :value="n.Network"
                  @update:value="changeNetwork"
                  :options="[
                    { label: 'WebSocket', value: 'ws' },
                    { label: 'TCP', value: 'tcp' },
                    { label: 'gRPC', value: 'grpc' },
                    { label: 'HTTPUpgrade', value: 'httpupgrade' },
                  ]"
              /></label>
              <label
                >连接安全<n-select
                  :value="security"
                  @update:value="updateSecurity"
                  :options="[
                    { label: '无', value: 'none' },
                    { label: 'TLS', value: 'tls' },
                    {
                      label: 'REALITY',
                      value: 'reality',
                      disabled: n.Kind === 'vmess' || !['tcp', 'grpc'].includes(n.Network),
                    },
                  ]"
              /></label>
            </div>
            <div v-if="['ws', 'httpupgrade'].includes(n.Network)" class="fields">
              <label>Host<n-input v-model:value="n.WSHost" placeholder="默认服务器地址" /></label>
              <label>路径<n-input v-model:value="n.Path" placeholder="/" /></label>
            </div>
            <template v-if="n.Network === 'grpc'">
              <div class="fields">
                <label>服务名<n-input v-model:value="n.ServiceName" placeholder="serviceName" /></label>
                <label>Authority<n-input v-model:value="n.Authority" placeholder="可选" /></label>
              </div>
              <n-checkbox v-model:checked="n.MultiMode">gRPC Multi 模式</n-checkbox>
            </template>
            <div v-if="security !== 'none'" class="fields">
              <label
                >服务器名称（SNI）<n-input
                  v-model:value="n.SNI"
                  :placeholder="security === 'reality' ? '必填' : '默认服务器地址'"
              /></label>
              <label>客户端指纹<n-input v-model:value="n.ClientFP" placeholder="chrome" /></label>
            </div>
            <label v-if="security === 'tls'"
              >ALPN<n-input v-model:value="n.ALPN" placeholder="可选，如 h2,http/1.1"
            /></label>
            <template v-if="security === 'reality'">
              <label>REALITY 公钥<n-input v-model:value="n.PublicKey" placeholder="pbk" /></label>
              <div class="fields">
                <label>Short ID<n-input v-model:value="n.ShortID" placeholder="可选，十六进制" /></label>
                <label>SpiderX<n-input v-model:value="n.SpiderX" placeholder="/" /></label>
              </div>
            </template>
            <n-checkbox
              v-if="n.Kind === 'vless' && n.Network === 'tcp' && security !== 'none'"
              :checked="!!n.Flow"
              @update:checked="(v) => (n.Flow = v ? 'xtls-rprx-vision' : '')"
              >启用 XTLS Vision</n-checkbox
            >
          </template>
        </template>
        <template v-if="modal === 'route'">
          <label
            >线路名称（可选）<n-input
              v-model:value="r.Alias"
              :maxlength="48"
              clearable
              placeholder="留空显示节点名称"
          /></label>
          <label
            >本地端口 · 127.0.0.1<n-input-number v-model:value="r.Port" :min="1024" :max="65535"
          /></label>
          <label
            >入口节点或独立代理<n-select
              filterable
              v-model:value="r.Entry"
              :options="entries"
              @update:value="r.Exit = ''; r.Peers = (r.Peers || '').split('\n').filter(n => n !== $event).join('\n'); r.Backups = (r.Backups || '').split('\n').filter(n => n !== $event).join('\n')"
          /></label>
          <label v-for="field in poolFields" :key="field.key">{{field.label}}
            <n-select multiple filterable clearable :value="r[field.key]?.split('\n').filter(Boolean) || []"
              :options="state.Nodes.filter(n => n.Name !== r.Entry && !(r[field.other] || '').split('\n').includes(n.Name) && (!r.Exit || !residential(n))).map(asOption)"
              @update:value="(names: string[]) => r[field.key] = names.join('\n')" />
          </label>
          <label v-if="node(r.Entry) && !residential(node(r.Entry)!)"
            >住宅出口<n-select
              filterable
              v-model:value="r.Exit"
              :options="[{ label: '仅使用入口节点', value: '' }, ...exits]"
          /></label>
          <div class="pin">
            <div class="heading">
              <b><RotateCw />自动重连</b
              ><n-switch
                aria-label="自动重连"
                :value="!r.NoReconnect"
                @update:value="(v) => (r.NoReconnect = !v)"
              />
            </div>
            <p>
              SSH
              会话断开后自动恢复。其他线路按请求连接，建连遇到网络错误时重试。已监听的端口检测失败时最多复测 3
              次。
            </p>
          </div>
        </template>
        <div v-if="error" class="alert">{{ error }}</div>
        <div class="actions end">
          <n-button :disabled="busy" @click="close">取消</n-button>
          <n-button v-if="modal === 'names'" type="primary" :loading="busy" @click="saveNames"
            >保存名称</n-button
          >
          <n-button
            v-else-if="modal === 'sub'"
            type="primary"
            :disabled="!sub.name.trim() || (!sub.edit && !sub.url.trim())"
            :loading="busy"
            @click="saveSub"
            >{{ sub.edit ? '保存订阅' : '导入订阅' }}</n-button
          >
          <n-button
            v-else-if="modal === 'remove'"
            type="error"
            :loading="busy"
            @click="run(() => api.RemoveSubscription(sub.name, sub.keep), '订阅已移除', true)"
            >确认移除</n-button
          >
          <n-button
            v-else-if="modal === 'node' && linkMode && subscriptionLink"
            type="primary"
            @click="openSub(undefined, links.trim())"
            >添加订阅</n-button
          >
          <n-button
            v-else-if="modal === 'node' && linkMode"
            type="primary"
            :loading="busy"
            :disabled="parsing || !report || (!oneSSH && (!report.Added || !!report.Invalid))"
            @click="importLinks"
            >{{
              oneSSH ? '核对 SSH 指纹' : report?.Added ? '确认添加 ' + report.Added + ' 条' : '确认添加'
            }}</n-button
          >
          <n-button v-else type="primary" :loading="busy" @click="modal === 'node' ? saveNode() : saveRoute()"
            >保存{{ modal === 'node' ? '节点' : '端口' }}</n-button
          >
        </div>
      </div>
    </n-modal>
    <div class="toast" v-if="note" :class="{ bad: failure }">
      <X v-if="failure" /><Check v-else />{{ note }}
    </div>
  </n-config-provider>
</template>
