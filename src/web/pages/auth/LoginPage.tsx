import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { post, errorText } from '../../lib/api';
import { useRefreshSession, useSession } from '../../lib/session';
import { Button } from '../../components/ui/button';
import { Field, Input, PasswordInput } from '../../components/ui/form';
import { Alert } from '../../components/ui/misc';
import { AuthLayout } from './AuthLayout';

export function LoginPage() {
  const { data: session } = useSession();
  const refresh = useRefreshSession();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [showOwnerForm, setShowOwnerForm] = useState(!session?.portalUrl);

  useEffect(() => {
    if (!session?.portalUrl) setShowOwnerForm(true);
  }, [session?.portalUrl]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await post('/auth/login', { email, password });
      await refresh();
      const next = params.get('next');
      navigate(next && next.startsWith('/') && !next.startsWith('//') ? next : '/', { replace: true });
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout title={`Sign in to ${session?.instanceName ?? 'CodemoInbox'}`} footer={<Link to="/recover" className="hover:text-fg">Owner locked out?</Link>}>
      {session?.portalUrl ? (
        <div className="space-y-4">
          <div className="rounded-lg border border-border bg-surface-2 p-4 text-sm">
            <p className="font-medium text-fg">Direct access restricted to Codemo Portal</p>
            <p className="mt-1 text-[13px] text-muted">
              {session.portalConfigured
                ? 'For security, direct browser access to the standalone OpenInbox UI is disabled for members. Open My inbox inside Codemo Portal instead.'
                : 'Portal link is set. Finish adding the Portal SSO keys and introspection secret in Worker settings, then read and send mail inside Codemo Portal.'}
            </p>
            <a
              href={session.portalUrl}
              className="mt-3 inline-flex h-10 w-full items-center justify-center rounded-md bg-primary px-4 text-sm font-medium text-primary-fg hover:opacity-95"
            >
              Open Codemo Portal
            </a>
          </div>
          <button
            type="button"
            onClick={() => setShowOwnerForm((v) => !v)}
            className="w-full text-center text-xs text-muted hover:text-fg underline underline-offset-2"
          >
            {showOwnerForm ? 'Hide owner password sign-in' : 'Break-glass owner password sign-in'}
          </button>
        </div>
      ) : (
        <Alert tone="neutral">
          Set <code className="font-mono text-xs">PORTAL_ORIGIN</code> and Portal SSO keys in Worker settings to link this Worker to Codemo Portal, or sign in below as the instance owner.
        </Alert>
      )}

      {showOwnerForm && (
        <form onSubmit={submit} className="mt-4 space-y-4">
          {error && <Alert tone="danger">{error}</Alert>}
          <Field label="Email" id="email">
            <Input id="email" type="email" autoComplete="username" autoFocus={!session?.portalUrl} required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@yourdomain.com" />
          </Field>
          <Field label="Password" id="password">
            <PasswordInput id="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <Button type="submit" variant="primary" className="w-full justify-center" size="lg" loading={busy}>
            Sign in
          </Button>
        </form>
      )}
    </AuthLayout>
  );
}
