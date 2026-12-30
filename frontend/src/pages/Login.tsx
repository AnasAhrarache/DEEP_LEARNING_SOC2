import { useState, type FormEvent } from 'react'
import { messageOf, post, type User } from '../api'
import { Icon } from '../components/icons'

export function Login({ ended, onLogin }: { ended: boolean; onLogin: (user: User) => void }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    try {
      onLogin(await post<User>('/login', { username: form.get('username'), password: form.get('password') }))
    } catch (e) {
      setError(messageOf(e))
      setBusy(false)
    }
  }
  return (
    <main className="login">
      <form className="panel" onSubmit={(e) => void submit(e)}>
        <div className="login-head"><span className="logo"><Icon name="shield" size={30} /></span>
          <h1>CyberSOC AI</h1><p className="muted">An assistant for security analysts. A person always decides.</p></div>
        {ended && !error && <div className="note">Your session has expired. Sign in again.</div>}
        <label>User name<input name="username" autoComplete="username" required autoFocus /></label>
        <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
        {error && <div className="note note-bad" role="alert">{error}</div>}
        <button className="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </main>
  )
}
