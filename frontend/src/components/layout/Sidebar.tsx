export type PageId =
  | 'overview'
  | 'playground'
  | 'agents'
  | 'policies'
  | 'tokens'
  | 'audit'

interface NavItem {
  id: PageId
  label: string
  subtitle: string
}

const OPERATIONS_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', subtitle: 'Posture & live telemetry' },
  { id: 'playground', label: 'Agent Playground', subtitle: 'Live AI + gateway trace' },
]

const SECURITY_ITEMS: NavItem[] = [
  { id: 'agents', label: 'Agent Registry', subtitle: 'Identities & tool ceilings' },
  { id: 'policies', label: 'Policies & Guardrails', subtitle: 'Rules & version caps' },
  { id: 'tokens', label: 'Access Passes', subtitle: 'Ed25519 mint & revoke' },
  { id: 'audit', label: 'Red-Team & Audit Trail', subtitle: '18 checks & log verify' },
]

export function Sidebar({
  activePage,
  onSelectPage,
  mobileOpen,
  onCloseMobile,
  policyVersion,
  aiMode,
}: {
  activePage: PageId
  onSelectPage: (page: PageId) => void
  mobileOpen: boolean
  onCloseMobile: () => void
  policyVersion?: string
  aiMode?: string
}) {
  const renderGroup = (title: string, items: NavItem[]) => (
    <div className="space-y-1">
      <p className="px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        {title}
      </p>
      {items.map((item) => {
        const active = activePage === item.id
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              onSelectPage(item.id)
              onCloseMobile()
            }}
            className={`w-full rounded-xl px-3 py-2 text-left transition ${
              active
                ? 'bg-indigo-50 text-indigo-700 ring-1 ring-indigo-200'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            <div className="text-sm font-semibold">{item.label}</div>
            <div className={`text-[11px] ${active ? 'text-indigo-500' : 'text-slate-400'}`}>
              {item.subtitle}
            </div>
          </button>
        )
      })}
    </div>
  )

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/30 backdrop-blur-sm lg:hidden"
          onClick={onCloseMobile}
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-200 bg-white transition-transform lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center gap-3 border-b border-slate-200 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-600 text-sm font-bold text-white shadow-sm">
            A
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-slate-900">Aegisthra</div>
            <div className="text-[11px] text-slate-500">Zero-Trust AI Gateway</div>
          </div>
        </div>

        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5">
          {renderGroup('Platform', OPERATIONS_ITEMS)}
          {renderGroup('Security Control Plane', SECURITY_ITEMS)}
        </nav>

        <div className="border-t border-slate-200 p-4">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs space-y-1">
            <div className="font-semibold text-slate-800">Control Plane</div>
            <div className="text-[11px] text-slate-500">
              Policy: <span className="font-mono font-medium text-slate-700">{policyVersion ?? '—'}</span> · EdDSA
            </div>
            <div className="text-[11px] text-slate-500">
              Engine: <span className="font-mono font-medium text-slate-700">{aiMode ?? 'offline'}</span>
            </div>
          </div>
        </div>
      </aside>
    </>
  )
}
