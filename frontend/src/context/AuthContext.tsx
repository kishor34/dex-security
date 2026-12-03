import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import {
  loginApi,
  registerApi,
  fetchCurrentUser,
  logoutApi,
  refreshTokenApi,
} from '../services/securityStudioService';

export interface UserProfile {
  id?: number;
  email: string;
  first_name?: string;
  last_name?: string;
  full_name?: string;
  name?: string;
  role?: string;
  organization?: string;
  organization_id?: number;
  workspace_tier?: string;
}

interface AuthContextType {
  user: UserProfile | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  isCheckingSession: boolean;
  login: (email: string, pass: string, remember_me?: boolean) => Promise<void>;
  register: (payload: any) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(() => {
    const saved = localStorage.getItem('dex_user');
    return saved ? JSON.parse(saved) : null;
  });

  const [token, setToken] = useState<string | null>(() => {
    return localStorage.getItem('dex_token') || localStorage.getItem('dex_access_token');
  });

  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isCheckingSession, setIsCheckingSession] = useState<boolean>(true);

  const handleAuthSuccess = useCallback(
    (userData: UserProfile, accessToken: string, refreshToken?: string, expiresIn?: number) => {
      setUser(userData);
      setToken(accessToken);
      setIsCheckingSession(false);
      localStorage.setItem('dex_token', accessToken);
      localStorage.setItem('dex_access_token', accessToken);
      localStorage.setItem('dex_qa_token', accessToken);
      localStorage.setItem('dex_user', JSON.stringify(userData));
      if (refreshToken) {
        localStorage.setItem('dex_refresh_token', refreshToken);
      }
      if (expiresIn) {
        localStorage.setItem('dex_auth_expires_at', String(Date.now() + expiresIn * 1000));
      }
    },
    []
  );

  useEffect(() => {
    const onSessionEnded = () => {
      setUser(null);
      setToken(null);
      setIsCheckingSession(false);
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'dex_access_token' && !e.newValue) {
        onSessionEnded();
      }
    };
    window.addEventListener('dex:session_ended', onSessionEnded);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener('dex:session_ended', onSessionEnded);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  useEffect(() => {
    const storedToken = localStorage.getItem('dex_token') || localStorage.getItem('dex_access_token');
    const storedRefresh = localStorage.getItem('dex_refresh_token');
    if (!storedToken && !storedRefresh) {
      setIsCheckingSession(false);
      return;
    }

    const verify = async () => {
      try {
        if (!storedToken && storedRefresh) {
          const refreshed = await refreshTokenApi(storedRefresh);
          if (refreshed?.access_token) {
            setToken(refreshed.access_token);
            if (refreshed.user) {
              setUser(refreshed.user);
              localStorage.setItem('dex_user', JSON.stringify(refreshed.user));
            }
          }
        }
        const u = await fetchCurrentUser();
        if (u && u.email) {
          setUser(u);
          setToken(localStorage.getItem('dex_token') || localStorage.getItem('dex_access_token'));
          localStorage.setItem('dex_user', JSON.stringify(u));
        }
      } catch {
        setUser(null);
        setToken(null);
        localStorage.removeItem('dex_token');
        localStorage.removeItem('dex_access_token');
        localStorage.removeItem('dex_qa_token');
        localStorage.removeItem('dex_refresh_token');
        localStorage.removeItem('dex_user');
        localStorage.removeItem('dex_auth_expires_at');
      } finally {
        setIsCheckingSession(false);
      }
    };

    verify();
  }, []);

  const login = async (email: string, pass: string, remember_me: boolean = false) => {
    setIsLoading(true);
    try {
      const res = await loginApi(email, pass, remember_me);
      if (res && res.access_token) {
        handleAuthSuccess(res.user, res.access_token, res.refresh_token, res.expires_in);
      }
    } finally {
      setIsLoading(false);
    }
  };

  const register = async (payload: any) => {
    setIsLoading(true);
    try {
      const res = await registerApi(payload);
      if (res && res.access_token) {
        handleAuthSuccess(res.user, res.access_token, res.refresh_token, res.expires_in);
      }
    } finally {
      setIsLoading(false);
    }
  };

  const logout = async () => {
    setIsLoading(true);
    try {
      await logoutApi();
    } finally {
      setUser(null);
      setToken(null);
      setIsLoading(false);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!user && !!token,
        isLoading,
        isCheckingSession,
        login,
        register,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuthContext = () => {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuthContext must be used within an AuthProvider');
  return ctx;
};
