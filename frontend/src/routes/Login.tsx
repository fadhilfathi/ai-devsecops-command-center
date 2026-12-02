import { useState, type FormEvent } from 'react';
import { ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { devLogin, login } from '@/lib/auth';

const inputClassName =
  'w-full rounded-md border border-aion-border bg-aion-surface2 px-2.5 py-1.5 text-sm text-aion-text placeholder:text-aion-muted focus:border-aion-accent/50 focus:outline-hidden focus:ring-1 focus:ring-aion-accent/30';

/**
 * Login — credential login gate (with dev-login shortcut in dev builds).
 * Shown when `VITE_USE_MOCKS=false` and the user has no token.
 */
export function Login() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function runAuth(action: () => Promise<void>) {
    setSubmitting(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Login failed. Check your credentials and that auth-service is reachable.',
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    await runAuth(() => login(email.trim(), password));
  }

  async function handleDevLogin() {
    const trimmed = email.trim();
    if (!trimmed) return;
    await runAuth(() => devLogin(trimmed));
  }

  return (
    <div className="grid h-full place-items-center bg-aion-bg">
      <Card className="w-80">
        <Card.Header title="AI-DevSecOps Command Center" subtitle="Sign in to continue" />
        <Card.Body>
          <form onSubmit={handleSubmit} className="flex flex-col gap-3">
            <label className="text-xs text-aion-muted" htmlFor="login-email">
              Email
            </label>
            <input
              id="login-email"
              type="email"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@aicc.local"
              className={inputClassName}
            />
            <label className="text-xs text-aion-muted" htmlFor="login-password">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className={inputClassName}
            />
            {error && <p className="text-xs text-aion-danger">{error}</p>}
            <Button type="submit" variant="primary" size="md" disabled={submitting}>
              <ShieldCheck className="h-4 w-4" />
              {submitting ? 'Signing in…' : 'Sign in'}
            </Button>
            {/* ponytail: Vite statically strips import.meta.env.DEV in production builds */}
            {import.meta.env.DEV && (
              <Button
                type="button"
                variant="secondary"
                size="md"
                disabled={submitting || !email.trim()}
                onClick={handleDevLogin}
              >
                Dev sign-in (no password)
              </Button>
            )}
          </form>
        </Card.Body>
      </Card>
    </div>
  );
}
