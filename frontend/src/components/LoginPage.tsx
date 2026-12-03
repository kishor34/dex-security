import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  Lock,
  Mail,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Building2,
  User as UserIcon,
  Briefcase,
  ArrowRight,
  ArrowLeft,
} from 'lucide-react';
import { useAuthContext } from '../context/AuthContext';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Checkbox } from './ui/checkbox';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from './ui/select';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from './ui/card';

type AuthMode = 'login' | 'register';

interface LoginPageProps {
  initialMode?: AuthMode;
  onBackToOverview?: () => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ initialMode = 'login', onBackToOverview }) => {
  const { login, register, isLoading } = useAuthContext();
  const [mode, setMode] = useState<AuthMode>(initialMode);

  useEffect(() => {
    setMode(initialMode);
    setErrorMessage(null);
  }, [initialMode]);

  // Sign in state initialized from DeX app remember-me storage
  const [loginEmail, setLoginEmail] = useState(() => {
    const savedRemember = localStorage.getItem('dex_remember_me') === 'true';
    const savedExpiresAt = Number(localStorage.getItem('dex_remember_expires_at') || '0');
    const isStillValid = savedRemember && (!savedExpiresAt || Date.now() < savedExpiresAt);
    return isStillValid ? (localStorage.getItem('dex_remembered_email') || '') : '';
  });

  const [loginPassword, setLoginPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(() => {
    return localStorage.getItem('dex_remember_me') === 'true';
  });

  // Register state
  const [firstName, setFirstName] = useState('');
  const [lastName, setLastName] = useState('');
  const [regEmail, setRegEmail] = useState('');
  const [company, setCompany] = useState('');
  const [jobRole, setJobRole] = useState('Security Engineer');
  const [workspaceType, setWorkspaceType] = useState('enterprise');
  const [regPassword, setRegPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // Password visibility
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleGoogleSso = () => {
    const kcBase = import.meta.env.VITE_KEYCLOAK_URL || 'https://dex-keycloak.colakin.com';
    const kcRealm = import.meta.env.VITE_KEYCLOAK_REALM || 'dex-enterprise-realm';
    const kcClientId = import.meta.env.VITE_KEYCLOAK_CLIENT_ID || 'dex-frontend';
    const redirectUri = encodeURIComponent(window.location.origin + window.location.pathname);
    const stateNonce = Math.random().toString(36).substring(2) + Date.now().toString(36);
    sessionStorage.setItem('dex_login_state', stateNonce);

    const googleAuthUrl = `${kcBase}/realms/${kcRealm}/protocol/openid-connect/auth?client_id=${kcClientId}&redirect_uri=${redirectUri}&response_type=code&scope=openid email profile&kc_idp_hint=google&state=${stateNonce}`;
    window.location.href = googleAuthUrl;
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    try {
      await login(loginEmail.trim(), loginPassword, rememberMe);

      if (rememberMe) {
        const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
        localStorage.setItem('dex_remember_me', 'true');
        localStorage.setItem('dex_remembered_email', loginEmail.trim());
        localStorage.setItem('dex_remember_expires_at', String(Date.now() + thirtyDaysMs));
      } else {
        localStorage.removeItem('dex_remember_me');
        localStorage.removeItem('dex_remembered_email');
        localStorage.removeItem('dex_remember_expires_at');
      }
    } catch (err: any) {
      setErrorMessage(err.message || 'Invalid email or password. Please verify credentials.');
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    if (regPassword !== confirmPassword) {
      setErrorMessage('Passwords do not match. Please verify your password confirmation.');
      return;
    }

    if (regPassword.length < 6) {
      setErrorMessage('Password must be at least 6 characters in length.');
      return;
    }

    try {
      await register({
        first_name: firstName.trim(),
        last_name: lastName.trim(),
        email: regEmail.trim(),
        password: regPassword,
        company: company.trim() || 'DeX Enterprise',
        job_role: jobRole,
        workspace_type: workspaceType,
      });
    } catch (err: any) {
      setErrorMessage(err.message || 'Registration failed. Please check your inputs.');
    }
  };

  return (
    <div className="relative overflow-hidden min-h-dvh flex flex-col justify-center items-center p-3.5 sm:p-6 bg-[#f8fafc] text-slate-900 selection:bg-dex-blue selection:text-white">
      {/* Background ambient radial glows */}
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[580px] h-[580px] bg-blue-500/5 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute bottom-10 right-10 w-[360px] h-[360px] bg-amber-500/5 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-lg relative z-10 space-y-5">
        {onBackToOverview && (
          <div className="flex justify-start">
            <button
              type="button"
              onClick={onBackToOverview}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-white border border-slate-200/90 text-xs font-semibold text-slate-600 hover:text-dex-blue hover:border-blue-200 shadow-2xs transition-colors cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Overview</span>
            </button>
          </div>
        )}
        {/* Brand Header */}
        <div className="text-center space-y-2">
          <div className="inline-flex items-center justify-center w-14 h-14 sm:w-16 sm:h-16 rounded-2xl bg-white border border-slate-200/90 shadow-md shadow-blue-500/10 mx-auto transition-transform hover:scale-105">
            <img
              src="/assets/dex-icon-blue.svg"
              alt="DeX Logo"
              className="w-9 h-9 sm:w-10 sm:h-10 object-contain"
            />
          </div>
          <div>
            <h1 className="text-2xl sm:text-3xl font-black text-slate-900 tracking-tight">
              Colakin <span className="text-dex-blue">DeX</span> Security Studio
            </h1>
            <p className="text-xs sm:text-sm text-slate-500 font-medium mt-1">
              Autonomous Pentest &bull; AST Surgical Auto-Fix &bull; OWASP Attestation
            </p>
          </div>
        </div>

        {/* Auth Card */}
        <Card className="rounded-3xl border-slate-200/90 shadow-xl shadow-slate-900/5 overflow-hidden">
          <CardHeader className="space-y-3.5 p-5 sm:p-7 pb-2">
            {/* Mode Switcher Tabs */}
            <div className="p-1 rounded-2xl bg-slate-100/90 border border-slate-200/80 grid grid-cols-2 shadow-inner">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setErrorMessage(null);
                }}
                className={`py-2 px-4 rounded-xl text-xs font-bold transition-all duration-200 cursor-pointer touch-target ${
                  mode === 'login'
                    ? 'bg-dex-blue text-white shadow-sm shadow-blue-500/25'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-white/60'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setErrorMessage(null);
                }}
                className={`py-2 px-4 rounded-xl text-xs font-bold transition-all duration-200 cursor-pointer touch-target ${
                  mode === 'register'
                    ? 'bg-dex-blue text-white shadow-sm shadow-blue-500/25'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-white/60'
                }`}
              >
                Create Account
              </button>
            </div>

            <div>
              <CardTitle className="text-base font-bold text-slate-900">
                {mode === 'login' ? 'Sign In to Security Studio' : 'Create Enterprise Security Profile'}
              </CardTitle>
              <CardDescription className="text-xs text-slate-500 mt-1">
                {mode === 'login'
                  ? 'Access your authenticated pentests, AST patch engine, and compliance attestations.'
                  : 'Register your security engineering profile for audited multi-tier verification.'}
              </CardDescription>
            </div>
          </CardHeader>

          <CardContent className="space-y-5 p-6 sm:p-8 pt-2">
            {errorMessage && (
              <div className="flex items-start gap-2.5 p-3.5 rounded-[20px] bg-rose-50 border border-rose-200 text-rose-700 text-xs animate-in fade-in">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600" />
                <span className="leading-relaxed font-medium">{errorMessage}</span>
              </div>
            )}

            {/* ── Sign In Form ──────────────────────────────────────────────── */}
            {mode === 'login' && (
              <div className="space-y-4">
                {/* Social Keycloak SSO Button */}
                <button
                  type="button"
                  onClick={handleGoogleSso}
                  disabled={isLoading}
                  className="w-full flex items-center justify-center gap-3 px-4 py-2.5 border border-slate-300 bg-white rounded-2xl hover:bg-slate-50 transition-all font-semibold text-slate-700 shadow-xs text-xs disabled:opacity-50 cursor-pointer"
                >
                  <svg className="w-4 h-4" viewBox="0 0 24 24">
                    <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                    <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
                    <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z" />
                    <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z" />
                  </svg>
                  <span>Continue with Google / Keycloak SSO</span>
                </button>

                <div className="relative flex items-center justify-center my-2">
                  <div className="absolute inset-0 flex items-center">
                    <div className="w-full border-t border-slate-200" />
                  </div>
                  <div className="relative px-3 bg-white text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
                    Or sign in with email
                  </div>
                </div>

                <form onSubmit={handleLoginSubmit} className="space-y-4">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Email Address
                    </label>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                      <Input
                        type="email"
                        value={loginEmail}
                        onChange={(e) => setLoginEmail(e.target.value)}
                        required
                        autoComplete="email"
                        placeholder="name@company.com"
                        className="pl-10 h-11 bg-slate-50/80"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Password
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                      <Input
                        type={showPassword ? 'text' : 'password'}
                        value={loginPassword}
                        onChange={(e) => setLoginPassword(e.target.value)}
                        required
                        autoComplete="current-password"
                        placeholder="Enter password"
                        className="pl-10 pr-10 h-11 bg-slate-50/80"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-3.5 top-3.5 text-slate-400 hover:text-slate-600 transition-colors cursor-pointer"
                        aria-label={showPassword ? 'Hide password' : 'Show password'}
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-1">
                    <div className="flex items-center gap-2.5 cursor-pointer select-none">
                      <Checkbox
                        id="remember-me"
                        checked={rememberMe}
                        onCheckedChange={(checked) => setRememberMe(!!checked)}
                      />
                      <label
                        htmlFor="remember-me"
                        className="text-xs text-slate-600 font-medium cursor-pointer"
                      >
                        Remember me for 30 days
                      </label>
                    </div>
                  </div>

                  <div className="pt-2 flex flex-col gap-2.5">
                    <Button
                      type="submit"
                      size="lg"
                      loading={isLoading}
                      className="w-full h-12 rounded-2xl font-bold text-sm shadow-md shadow-blue-500/20 hover:shadow-lg hover:shadow-blue-500/25 bg-dex-blue hover:bg-dex-blue-hover text-white flex items-center justify-center gap-2 transition-all duration-200 hover:-translate-y-0.5 active:translate-y-0 cursor-pointer border border-blue-500/30 ring-1 ring-white/20 inset"
                    >
                      <span>Sign In to Security Studio</span>
                      <ArrowRight className="w-4 h-4 text-white" />
                    </Button>
                  </div>

                  <div className="text-center pt-2">
                    <p className="text-xs text-slate-500">
                      Don't have an enterprise account?{' '}
                      <button
                        type="button"
                        onClick={() => {
                          setMode('register');
                          setErrorMessage(null);
                        }}
                        className="font-bold text-dex-blue hover:underline cursor-pointer"
                      >
                        Create an account
                      </button>
                    </p>
                  </div>
                </form>
              </div>
            )}

            {/* ── Create Account Form ────────────────────────────────────────── */}
            {mode === 'register' && (
              <form onSubmit={handleRegisterSubmit} className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      First Name
                    </label>
                    <div className="relative">
                      <UserIcon className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                      <Input
                        type="text"
                        value={firstName}
                        onChange={(e) => setFirstName(e.target.value)}
                        required
                        placeholder="Alex"
                        className="pl-10 h-11 bg-slate-50/80"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Last Name
                    </label>
                    <Input
                      type="text"
                      value={lastName}
                      onChange={(e) => setLastName(e.target.value)}
                      required
                      placeholder="Mercer"
                      className="h-11 bg-slate-50/80"
                    />
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                    Work Email
                  </label>
                  <div className="relative">
                    <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                    <Input
                      type="email"
                      value={regEmail}
                      onChange={(e) => setRegEmail(e.target.value)}
                      required
                      placeholder="alex.mercer@enterprise.com"
                      className="pl-10 h-11 bg-slate-50/80"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Company
                    </label>
                    <div className="relative">
                      <Building2 className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                      <Input
                        type="text"
                        value={company}
                        onChange={(e) => setCompany(e.target.value)}
                        placeholder="DeX Cyber Corp"
                        className="pl-10 h-11 bg-slate-50/80"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Job Role
                    </label>
                    <Select value={jobRole} onValueChange={setJobRole}>
                      <SelectTrigger className="h-11 bg-slate-50/80">
                        <SelectValue placeholder="Select role" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="Security Engineer">Security Engineer</SelectItem>
                        <SelectItem value="DevSecOps Lead">DevSecOps Lead</SelectItem>
                        <SelectItem value="CISO / Exec">CISO / Exec</SelectItem>
                        <SelectItem value="Full-Stack Dev">Full-Stack Dev</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Password
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-3.5" />
                      <Input
                        type={showPassword ? 'text' : 'password'}
                        value={regPassword}
                        onChange={(e) => setRegPassword(e.target.value)}
                        required
                        placeholder="Min 6 characters"
                        className="pl-10 pr-10 h-11 bg-slate-50/80"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword(!showPassword)}
                        className="absolute right-3.5 top-3.5 text-slate-400 hover:text-slate-600 transition-colors cursor-pointer"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="block text-xs font-bold text-slate-700 uppercase tracking-wider">
                      Confirm
                    </label>
                    <Input
                      type={showPassword ? 'text' : 'password'}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      required
                      placeholder="Repeat password"
                      className="h-11 bg-slate-50/80"
                    />
                  </div>
                </div>

                <div className="pt-2">
                  <Button
                    type="submit"
                    size="lg"
                    loading={isLoading}
                    className="w-full h-12 rounded-2xl font-bold text-sm shadow-md shadow-blue-500/20 hover:shadow-lg hover:shadow-blue-500/25 bg-dex-blue hover:bg-dex-blue-hover text-white flex items-center justify-center gap-2 transition-all duration-200 hover:-translate-y-0.5 active:translate-y-0 cursor-pointer border border-blue-500/30 ring-1 ring-white/20 inset"
                  >
                    <span>Create Security Profile &amp; Launch</span>
                    <ArrowRight className="w-4 h-4 text-white" />
                  </Button>
                </div>

                <div className="text-center pt-2">
                  <p className="text-xs text-slate-500">
                    Already registered?{' '}
                    <button
                      type="button"
                      onClick={() => {
                        setMode('login');
                        setErrorMessage(null);
                      }}
                      className="font-bold text-dex-blue hover:underline cursor-pointer"
                    >
                      Sign In
                    </button>
                  </p>
                </div>
              </form>
            )}

            {/* Security assurance badge footer */}
            <div className="pt-3 border-t border-slate-100 flex items-center justify-center gap-2 text-[11px] text-slate-400 text-center">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
              <span>DeX Keycloak IAM &bull; Signed HS256 JWT &bull; OWASP ASVS Attested</span>
            </div>
          </CardContent>
        </Card>

        {/* Footer */}
        <p className="text-center text-xs text-slate-400">
          Powered by Colakin CLI &bull; Autonomous Security Verification Engine
        </p>
      </div>
    </div>
  );
};

export default LoginPage;
