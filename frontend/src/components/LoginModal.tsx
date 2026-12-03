import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { motion, AnimatePresence } from 'motion/react';
import { Lock, Mail, Key, AlertCircle, X, ShieldCheck } from 'lucide-react';
import { loginWithCredentials } from '../services/auth';
import {
  modalBackdropVariants,
  modalPanelVariants,
  buttonTapProps,
  SOC_EASE,
} from './motion/SocMotion';

interface LoginModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess?: () => void;
  initialMessage?: string;
}

export const LoginModal: React.FC<LoginModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  initialMessage,
}) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(initialMessage || null);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError('Please provide both username/email and password.');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      await loginWithCredentials(username.trim(), password);
      onSuccess?.();
      onClose();
    } catch (err: any) {
      const detail = err?.response?.data?.detail;
      setError(
        typeof detail === 'string'
          ? detail
          : 'Authentication failed. Please verify your credentials and try again.'
      );
    } finally {
      setLoading(false);
    }
  };

  const fillDevCredentials = () => {
    setUsername('admin@mailsentra.local');
    setPassword('MailSentraAdmin2026!');
    setError(null);
  };

  return createPortal(
    <AnimatePresence>
      {isOpen && (
        <motion.div
          variants={modalBackdropVariants}
          initial="hidden"
          animate="visible"
          exit="exit"
          onClick={onClose}
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
        >
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-labelledby="login-modal-title"
            variants={modalPanelVariants}
            initial="hidden"
            animate="visible"
            exit="exit"
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-md bg-[#0c1222] border border-slate-800 rounded-xl shadow-2xl overflow-hidden font-sans"
          >
            {/* Header */}
            <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-slate-950/70">
              <div className="flex items-center space-x-3">
                <div className="p-2 bg-sky-500/10 border border-sky-500/25 rounded-lg text-sky-400">
                  <Lock className="w-5 h-5" />
                </div>
                <div>
                  <h2 id="login-modal-title" className="text-base font-semibold text-slate-100 tracking-tight">SOC Analyst Authentication</h2>
                  <p className="text-xs text-slate-400">MailSentra Threat Defense Session</p>
                </div>
              </div>
              <motion.button
                type="button"
                onClick={onClose}
                {...buttonTapProps}
                aria-label="Close authentication modal"
                className="text-gray-400 hover:text-gray-200 transition-colors p-1 rounded-lg hover:bg-gray-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
              >
                <X className="w-4 h-4" />
              </motion.button>
            </div>

            {/* Form Body */}
            <form onSubmit={handleLogin} className="p-6 space-y-4">
              <AnimatePresence>
                {error && (
                  <motion.div
                    initial={{ opacity: 0, y: -6, height: 0 }}
                    animate={{ opacity: 1, y: 0, height: 'auto' }}
                    exit={{ opacity: 0, y: -4, height: 0 }}
                    transition={{ duration: 0.2, ease: SOC_EASE }}
                    className="p-3 bg-red-950/40 border border-red-800/80 rounded-xl flex items-start space-x-2.5 text-xs text-red-300 overflow-hidden"
                  >
                    <AlertCircle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
                    <span>{error}</span>
                  </motion.div>
                )}
              </AnimatePresence>

              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1.5">
                  Analyst Email / Username
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-gray-500 absolute left-3 top-2.5" />
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="analyst@mailsentra.local"
                    className="w-full bg-gray-950 border border-gray-800 rounded-lg pl-9 pr-3 py-2 text-xs text-white placeholder-gray-600 focus:outline-none focus:border-blue-500 transition-colors"
                    autoFocus
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-gray-300 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <Key className="w-4 h-4 text-gray-500 absolute left-3 top-2.5" />
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full bg-gray-950 border border-gray-800 rounded-lg pl-9 pr-3 py-2 text-xs text-white placeholder-gray-600 focus:outline-none focus:border-blue-500 transition-colors"
                  />
                </div>
              </div>

              <div className="pt-2 flex flex-col gap-2">
                <motion.button
                  type="submit"
                  disabled={loading}
                  {...buttonTapProps}
                  className="w-full py-2.5 px-4 bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 text-white font-medium text-xs rounded-lg transition-colors flex items-center justify-center space-x-2 shadow-lg shadow-blue-900/30"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>{loading ? 'Authenticating...' : 'Sign In to MailSentra'}</span>
                </motion.button>

                {/* Development shortcut for fast testing */}
                <motion.button
                  type="button"
                  onClick={fillDevCredentials}
                  whileTap={{ scale: 0.98 }}
                  className="text-[11px] text-gray-400 hover:text-blue-400 underline transition-colors self-center pt-1"
                >
                  Use Development Administrator Credentials
                </motion.button>
              </div>
            </form>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>,
    document.body
  );
};
