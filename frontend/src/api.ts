export type NodeInfo = {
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
}
export type Route = { Port: number; Entry: string; Exit: string; NoReconnect: boolean }
export type LiveRoute = Route & {
  Running: boolean
  Starting: boolean
  Active: number
  Failures: number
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
export type Snapshot = { Nodes: NodeInfo[]; Routes: LiveRoute[] }
export type Preview = { Nodes: number; Routes: number; Strict: number; Ports: number[] | null }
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
  PreviewLinks(text: string, fallback: string): Promise<LinkReport>
  ImportLinks(text: string, fallback: string): Promise<LinkReport>
  ReadSSHLink(text: string): Promise<NodeInfo>
  State(): Promise<Snapshot>
  Probe(port: number): Promise<number>
  CancelChecks(): Promise<void>
  SaveNode(n: NodeInfo, edit: boolean): Promise<void>
  DeleteNode(name: string): Promise<void>
  SaveRoute(old: number, r: Route): Promise<void>
  DeleteRoute(port: number): Promise<void>
  Start(port: number): Promise<void>
  Stop(port: number): Promise<void>
  SSHFingerprint(h: string, p: number, u: string): Promise<string>
  PreviewImport(base: number): Promise<Preview | null>
  ConfirmImport(ok: boolean): Promise<void>
}
declare global {
  interface Window {
    go: { main: { App: Backend } }
    runtime: { ClipboardSetText(s: string): Promise<boolean> }
  }
}
export const api = window.go.main.App
export const blank = (): NodeInfo => ({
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
})
export const residential = (n: NodeInfo) => ['http', 'https', 'socks5'].includes(n.Kind)
