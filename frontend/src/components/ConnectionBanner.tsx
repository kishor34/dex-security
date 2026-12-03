import React, { useCallback, useEffect, useState } from 'react';
import { pingHealthApi } from '../services/securityStudioService';

export const ConnectionBanner: React.FC = () => {
  const [offline, setOffline] = useState<boolean>(typeof navigator !== 'undefined' ? !navigator.onLine : false);
  const [apiDown, setApiDown] = useState<boolean>(false);
  const [checking, setChecking] = useState<boolean>(false);

  const check = useCallback(async () => {
    setChecking(true);
    const ok = await pingHealthApi();
    setApiDown(!ok);
    setChecking(false);
    return ok;
  }, []);

  useEffect(() => {
    const on = () => { setOffline(false); check(); };
    const off = () => setOffline(true);
    const onHealthEvent = (ev: Event) => {
      const detail = (ev as CustomEvent<boolean>).detail;
      if (typeof detail === 'boolean') {
        setApiDown(!detail);
      }
    };
    window.addEventListener('online', on);
    window.addEventListener('offline', off);
    window.addEventListener('dex-api-health', onHealthEvent);
    const t = setInterval(() => {
      if (typeof document === 'undefined' || !document.hidden) {
        check();
      }
    }, 45000);
    return () => {
      window.removeEventListener('online', on);
      window.removeEventListener('offline', off);
      window.removeEventListener('dex-api-health', onHealthEvent);
      clearInterval(t);
    };
  }, [check]);

  if (!offline && !apiDown) return null;
  const text = offline
    ? 'You are offline. Security scans cannot reach the backend server.'
    : 'Cannot reach the Security Studio backend server (Port 8027).';

  return (
    <div role="alert" className="sticky top-0 z-50 w-full bg-amber-50 border-b border-amber-300 text-amber-900 text-xs px-3 sm:px-4 py-2 flex flex-wrap items-center justify-center gap-2 sm:gap-3">
      <span className="font-semibold">{offline ? 'Offline' : 'Connection Problem'}:</span>
      <span>{text}</span>
      <button
        type="button"
        onClick={async () => { if (await check()) window.location.reload(); }}
        disabled={checking}
        className="px-3 py-1 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-semibold disabled:opacity-60 cursor-pointer touch-target"
      >
        {checking ? 'Checking...' : 'Retry'}
      </button>
    </div>
  );
};

export const NotFoundPage: React.FC = () => (
  <div className="min-h-dvh flex flex-col items-center justify-center p-6 bg-[#f8fafc] text-slate-800 text-center">
    <p className="text-6xl font-black text-slate-300">404</p>
    <h1 className="mt-2 text-lg font-bold">Page not found</h1>
    <p className="mt-1 text-sm text-slate-500">The address {typeof window !== 'undefined' ? window.location.pathname : ''} does not exist in DeX Security Studio.</p>
    <a href="/" className="mt-4 px-4 py-2.5 rounded-xl bg-dex-blue hover:bg-dex-blue-hover text-white text-sm font-semibold touch-target">Go to Security Studio</a>
  </div>
);
