/// <reference types="vite/client" />
import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios';
import { getToken, clearToken, isTokenExpired } from './auth';

const rawApiBaseUrl = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.trim();
const apiBaseUrl = rawApiBaseUrl?.replace(/\/+$/, '') || '/api/v1';

const api = axios.create({
  baseURL: apiBaseUrl,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor: attach valid token, proactively avoid sending expired tokens
api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = getToken();
  if (token) {
    if (isTokenExpired()) {
      // Proactively clear expired token to prevent invalid credentials error
      clearToken('Token expired locally');
    } else if (config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

// Response interceptor: centrally detect 401 Unauthorized token failures
api.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => {
    // 1. If no response is received (network error, timeout, server down), DO NOT clear token
    if (!error.response) {
      return Promise.reject(error);
    }

    const { status, data } = error.response;

    // 2. HTTP 403 Forbidden is an authorization/RBAC denial, NOT an invalid token.
    // The user identity is authenticated; they simply lack required role privileges.
    // DO NOT clear token on 403!
    if (status === 403) {
      return Promise.reject(error);
    }

    // 3. HTTP 401 Unauthorized: genuine authentication failure
    if (status === 401) {
      const detail = String((data as any)?.detail || '');
      clearToken(detail || 'Authentication token expired or rejected by server');
    }

    return Promise.reject(error);
  }
);

export default api;
