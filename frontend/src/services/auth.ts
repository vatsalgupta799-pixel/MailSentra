/**
 * Centralized Authentication & Session Management Service for MailSentra.
 * 
 * Provides robust token lifecycle management, proactive expiration checking,
 * debounced session-expiry notifications, and login helpers.
 */

import axios from 'axios';

export const TOKEN_STORAGE_KEY = 'mailsentra_token';

export interface JWTPayload {
  sub?: string;
  role?: string;
  exp?: number;
  iat?: number;
  iss?: string;
  aud?: string;
}

type AuthStateListener = (authenticated: boolean) => void;
type SessionExpiredListener = (reason: string) => void;

const authChangeListeners: Set<AuthStateListener> = new Set();
const sessionExpiredListeners: Set<SessionExpiredListener> = new Set();

let isNotifyingExpiry = false;

/**
 * Retrieves the raw JWT from persistent local storage.
 */
export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

/**
 * Safely decodes standard JWT payload claims without requiring external libraries.
 */
export function getDecodedToken(): JWTPayload | null {
  const token = getToken();
  if (!token) return null;
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const base64Url = parts[1];
    const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
    const jsonPayload = decodeURIComponent(
      atob(base64)
        .split('')
        .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
    return JSON.parse(jsonPayload) as JWTPayload;
  } catch {
    return null;
  }
}

/**
 * Returns true if the token is absent, malformed, or within 5 seconds of expiry.
 */
export function isTokenExpired(): boolean {
  const payload = getDecodedToken();
  if (!payload || !payload.exp) return true;
  // Exp claim is in seconds; check with 5s clock skew safety buffer
  const expiryTimeMs = payload.exp * 1000;
  return Date.now() + 5000 >= expiryTimeMs;
}

/**
 * Checks whether an active, non-expired session token is currently held.
 */
export function isAuthenticated(): boolean {
  const token = getToken();
  return Boolean(token && !isTokenExpired());
}

/**
 * Stores a valid token in localStorage and notifies all auth listeners.
 */
export function setToken(token: string): void {
  try {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } catch (err) {
    console.error('Failed to persist token to storage', err);
  }
  notifyAuthChange(true);
}

/**
 * Clears the session token and notifies listeners.
 * Prevents multiple simultaneous logouts or expiry dialog loops.
 */
export function clearToken(reason: string = 'Session expired or invalidated'): void {
  const hadToken = Boolean(getToken());
  try {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch (err) {
    console.error('Failed to remove token from storage', err);
  }

  if (hadToken) {
    notifyAuthChange(false);
    if (!isNotifyingExpiry) {
      isNotifyingExpiry = true;
      sessionExpiredListeners.forEach((listener) => {
        try {
          listener(reason);
        } catch (e) {
          console.error('Error in sessionExpiredListener', e);
        }
      });
      setTimeout(() => {
        isNotifyingExpiry = false;
      }, 1000);
    }
  }
}

/**
 * Subscribes to authentication status changes (login / logout).
 */
export function subscribeToAuthChange(listener: AuthStateListener): () => void {
  authChangeListeners.add(listener);
  return () => {
    authChangeListeners.delete(listener);
  };
}

/**
 * Subscribes to session expiration events.
 */
export function subscribeToSessionExpired(listener: SessionExpiredListener): () => void {
  sessionExpiredListeners.add(listener);
  return () => {
    sessionExpiredListeners.delete(listener);
  };
}

function notifyAuthChange(authenticated: boolean) {
  authChangeListeners.forEach((listener) => {
    try {
      listener(authenticated);
    } catch (e) {
      console.error('Error in authChangeListener', e);
    }
  });
}

/**
 * Authenticates against /api/v1/auth/login using OAuth2 password flow.
 */
export async function loginWithCredentials(username: string, password: string): Promise<string> {
  const params = new URLSearchParams();
  params.append('username', username);
  params.append('password', password);

  const response = await axios.post('/api/v1/auth/login', params, {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  });

  const accessToken = response.data?.access_token;
  if (!accessToken) {
    throw new Error('Server returned an empty or invalid access token response.');
  }

  setToken(accessToken);
  return accessToken;
}

/**
 * Logs out the current user session cleanly.
 */
export function logout(): void {
  clearToken('User initiated logout');
}
