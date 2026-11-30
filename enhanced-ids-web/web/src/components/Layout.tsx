import React from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Bell,
  History,
  LogOut,
  Settings,
  Shield,
  Upload,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export const Layout: React.FC = () => {
  const { user, logout } = useAuth();
  const location = useLocation();

  const navItems = [
    { to: '/upload', label: 'Upload & Analyse', icon: Upload },
    { to: '/history', label: 'History', icon: History },
    { to: '/live', label: 'Live Monitor', icon: Activity },
    { to: '/alerts', label: 'Alerts', icon: Bell },
    { to: '/settings', label: 'Settings', icon: Settings },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Scope & Dataset Warning Banner (required) */}
      <div className="bg-amber-950/70 border-b border-amber-700/50 px-4 py-2 text-xs text-amber-200 flex items-center justify-center gap-2 text-center">
        <AlertTriangle className="w-4 h-4 shrink-0 text-amber-400" />
        <span>
          Model trained on <strong>CICIDS2017</strong> only; accuracy on other networks is not
          guaranteed. Use only on networks you are authorised to monitor.
        </span>
      </div>

      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6 overflow-x-auto">
            <Link to="/upload" className="flex items-center gap-2 font-semibold text-white shrink-0">
              <Shield className="w-5 h-5 text-cyan-400" />
              <span>Enhanced IDS</span>
              <span className="text-[11px] font-normal text-slate-400 border border-slate-700 rounded px-1.5 py-0.5">
                CNN-BiGRU-Attention
              </span>
            </Link>

            <nav className="flex items-center gap-1">
              {navItems.map(({ to, label, icon: Icon }) => {
                const active = location.pathname.startsWith(to);
                return (
                  <Link
                    key={to}
                    to={to}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-sm whitespace-nowrap transition ${
                      active
                        ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                        : 'text-slate-300 hover:text-white hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    <span>{label}</span>
                  </Link>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-3 text-sm shrink-0">
            {user && (
              <>
                <span className="text-slate-300">
                  {user.username}{' '}
                  <span className="ml-1 text-xs uppercase px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                    {user.role}
                  </span>
                </span>
                <button
                  onClick={logout}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-700/80 text-xs cursor-pointer"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Logout
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        <Outlet />
      </main>
    </div>
  );
};
