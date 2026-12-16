import { io } from 'socket.io-client';
import { API_BASE_URL } from './api';

const SOCKET_URL = import.meta.env.VITE_SOCKET_URL ||
  (API_BASE_URL.startsWith('/') ? window.location.origin : new URL(API_BASE_URL).origin);

export function connectAuthenticatedSocket() {
  const token = localStorage.getItem('zeroshield_token');
  return io(SOCKET_URL, { auth: token ? { token } : {} });
}
