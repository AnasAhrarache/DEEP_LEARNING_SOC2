import { useEffect, useState } from 'react'
import { Link, Navigate, NavLink, Route, Routes } from 'react-router-dom'
import { get, post, SESSION_ENDED, useLoad, type System, type User } from './api'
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
  return (
    <div className="shell">
      <nav aria-label="Main">
        <Link to="/incidents" className="brand">CyberSOC AI</Link>
        <NavLink to="/incidents">Incidents</NavLink>
        <NavLink to="/graph">Knowledge graph</NavLink>
        <NavLink to="/approvals">Approvals</NavLink>
        <NavLink to="/monitoring">Monitoring</NavLink>
        <NavLink to="/audit">Audit log</NavLink>
        <NavLink to="/experiments">Experiments</NavLink>
        <div className="account">{user.username}<span>{user.role}</span><button onClick={onLogout}>Sign out</button></div>
      </nav>
      <div className="content">
        {system && <MockBanner backends={system.mock_backends} />}
        <main>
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
