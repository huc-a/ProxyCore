export type NodeInfo = {
  Alias: string
  Name: string
  Kind: string
  Host: string
  Port: number
  User: string
  Secret: string
  Fingerprint: string
  Network: string
  TLS: boolean
  Path: string
  WSHost: string
  SNI: string
  ClientFP: string
  Passphrase?: string
  KeyAuth: boolean
  PublicKey: string
  ShortID: string
  SpiderX: string
  Flow: string
  Cipher: string
  ALPN: string
  ServiceName: string
  Authority: string
  MultiMode: boolean
  ECH: string
  XHTTPMode: string
  Source: string
  SourceName: string
}
export type Route = { Peers?: string; Backups?: string; Alias: string; Port: number; Entry: string; Exit: string; NoReconnect: boolean }
export type LiveRoute = Route & {
  SelectedNode?: string
  Running: boolean
  RestartNeeded: boolean
  Starting: boolean
  Active: number
  Failures: number
  RestoreError?: string
  SSHStatus: string
  Reconnects: number
  Check: {
    Busy: boolean
    IP: string
    Country: string
    Source: string
    At: string
    Message: string
    Millis: number
  }
}
export type Sub = {
  ECHResolver: string
  Name: string
  Domain: string
  Hours: number
  Count: number
  Last: string
  Status: string
  Updating: boolean
}
export type Snapshot = { NodeChecks?: Record<string, LiveRoute["Check"]>; Subscriptions: Sub[]; Nodes: NodeInfo[]; Routes: LiveRoute[] }
export type LinkReport = {
  Rows: {
    Line: number
    Name: string
    Address: string
    Kind: string
    Transport: string
    Problem: string
    Duplicate: boolean
    VerifySSH: boolean
    Ports: number[]
  }[]
  Added: number
  Invalid: number
  Duplicates: number
}
interface Backend {
  SaveSubscriptionDNS(name: string, url: string, hours: number, edit: boolean, resolver: string): Promise<void>
  SaveSubscription(name: string, url: string, hours: number, edit: boolean): Promise<void>
  RefreshSubscription(name: string): Promise<void>
  RemoveSubscription(name: string, keep: boolean): Promise<void>
  PreviewLinks(text: string, fallback: string): Promise<LinkReport>
  ImportLinks(text: string, fallback: string): Promise<LinkReport>
  ReadSSHLink(text: string): Promise<NodeInfo>
  State(): Promise<Snapshot>
  ProbeNode(name: string): Promise<void>
  Probe(port: number): Promise<number>
  CancelChecks(): Promise<void>
  SaveNode(n: NodeInfo, edit: boolean): Promise<void>
  DeleteNode(name: string): Promise<void>
  SaveNames(port: number, alias: string, nodes: Record<string, string>): Promise<void>
  SaveRoute(old: number, r: Route): Promise<void>
  DeleteRoute(port: number): Promise<void>
  Restart(): Promise<void>
  Start(port: number): Promise<void>
  Stop(port: number): Promise<void>
  SSHFingerprint(h: string, p: number, u: string): Promise<string>
}
declare global {
  interface Window {
    go: { main: { App: Backend } }
    runtime: { ClipboardSetText(s: string): Promise<boolean> }
  }
}
export const api = window.go.main.App
export const blank = (): NodeInfo => ({
  Alias: '',
  Name: '',
  Kind: 'ssh',
  Host: '',
  Port: 22,
  User: '',
  Secret: '',
  Fingerprint: '',
  Network: 'ws',
  TLS: true,
  Path: '/',
  WSHost: '',
  SNI: '',
  ClientFP: '',
  KeyAuth: false,
  Passphrase: '',
  Cipher: '',
  Flow: '',
  PublicKey: '',
  ShortID: '',
  SpiderX: '',
  ALPN: '',
  ServiceName: '',
  Authority: '',
  MultiMode: false,
  ECH: '',
  XHTTPMode: '',
  Source: '',
  SourceName: '',
})
export const residential = (n: NodeInfo) => ['http', 'https', 'socks5'].includes(n.Kind)
