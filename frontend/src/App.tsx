import { useEffect, useState } from 'react'
import { Link, Navigate, NavLink, Route, Routes, useLocation, useNavigationType } from 'react-router-dom'
import { get, post, SESSION_ENDED, useLoad, type System, type User } from './api'
import { Icon, type IconName } from './components/icons'
import { Empty, Loading } from './components/ui'
import { Approvals } from './pages/Approvals'
import { Audit } from './pages/Audit'
import { Experiments } from './pages/Experiments'
import { GraphExplorer } from './pages/GraphExplorer'
import { Incident } from './pages/Incident'
import { Incidents } from './pages/Incidents'
import { Login } from './pages/Login'
import { Monitoring } from './pages/Monitoring'

export function MockBanner({ backends }: { backends: string[] }) {
  if (backends.length === 0) return null
  return <div className="mock-banner" role="note"><strong>Mock data</strong> Simulated components: {backends.join(', ')}.
    Results shown here are not real analyses.</div>
}

const MENU: [string, string, IconName][] = [
  ['/incidents', 'Incidents', 'alert'], ['/graph', 'Knowledge graph', 'graph'], ['/approvals', 'Approvals', 'approve'],
  ['/monitoring', 'Monitoring', 'pulse'], ['/audit', 'Audit log', 'log'], ['/experiments', 'Experiments', 'chart'],
]

export function App() {
  const [user, setUser] = useState<User | null | undefined>(undefined) // undefined: not known yet
  const [ended, setEnded] = useState(false)
  useEffect(() => {
    get<User>('/me').then(setUser, () => setUser(null))
    const end = () => { setEnded(true); setUser(null) }
    window.addEventListener(SESSION_ENDED, end)
    return () => window.removeEventListener(SESSION_ENDED, end)
  }, [])
  if (user === undefined) return <Loading what="the application" />
  if (user === null) return <Login ended={ended} onLogin={(u) => { setEnded(false); setUser(u) }} />
  return <Shell user={user} onLogout={() => void post('/logout').finally(() => setUser(null))} />
}

function Shell({ user, onLogout }: { user: User; onLogout: () => void }) {
  const system = useLoad<System>('/system', 30_000).data
  const { pathname } = useLocation()
  const back = useNavigationType() === 'POP' // the browser restores the position itself
  useEffect(() => { if (!back) window.scrollTo(0, 0) }, [pathname, back])
  return (
    <div className="shell">
      <a className="skip" href="#content">Skip to the content</a>
      <nav aria-label="Main">
        <Link to="/incidents" className="brand"><span className="logo"><Icon name="shield" size={22} /></span>CyberSOC AI</Link>
        <div className="menu">
          {MENU.map(([path, name, icon]) => <NavLink key={path} to={path}><Icon name={icon} />{name}</NavLink>)}
        </div>
        <div className="nav-foot">
          {system && <div className="system">
            <div title={system.sandbox.message}><i className={`dot ${system.sandbox.ready ? 'dot-good' : 'dot-bad'}`} />
              {system.sandbox.ready ? 'Sandbox ready' : 'Sandbox not available'}</div>
            <div title={system.model_name}>Model {system.model_name}</div>
          </div>}
          <div className="account">
            <span className="avatar"><Icon name="user" /></span>
            <div>{user.username}<span>Role: {user.role}</span></div>
            <button onClick={onLogout}><Icon name="exit" size={16} />Sign out</button>
          </div>
        </div>
      </nav>
      <div className="content">
        {system && <MockBanner backends={system.mock_backends} />}
        <main id="content" tabIndex={-1}>
          <Routes>
            <Route path="/" element={<Navigate to="/incidents" replace />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:alertId" element={<Incident user={user} />} />
            <Route path="/graph" element={<GraphExplorer />} />
            <Route path="/approvals" element={<Approvals user={user} system={system} />} />
            <Route path="/monitoring" element={<Monitoring />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/experiments" element={<Experiments />} />
            <Route path="*" element={<Empty>This page does not exist.</Empty>} />
          </Routes>
        </main>
      </div>
    </div>
  )
}
