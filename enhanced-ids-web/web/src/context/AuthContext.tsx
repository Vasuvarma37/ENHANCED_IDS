import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiClient, getStoredToken, setStoredToken, type UserInfo } from '../api/client';

interface AuthState {
  user: UserInfo | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthState | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [loading, setLoading] = useState(true);

  const checkSession = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      setUser(null);
      setLoading(false);
      return;
    }
    const { data, error } = await apiClient.GET('/api/auth/me');
    if (error || !data) {
      setStoredToken(null);
      setUser(null);
    } else {
      setUser(data);
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void checkSession();
  }, [checkSession]);

  const login = async (username: string, password: string) => {
    const { data, error, response } = await apiClient.POST('/api/auth/login', {
      body: { username, password },
    });
    if (error || !data) {
      const msg =
        response.status === 429
          ? 'Too many login attempts. Please wait a minute.'
          : 'Invalid username or password.';
      throw new Error(msg);
    }
    setStoredToken(data.access_token);
    setUser(data.user);
  };

  const logout = () => {
    setStoredToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, loading, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}

