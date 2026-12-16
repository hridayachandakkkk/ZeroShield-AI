export const API_BASE_URL = import.meta.env.VITE_API_URL || (import.meta.env.DEV ? '/api' : 'http://127.0.0.1:3000/api');

export class APIError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'APIError';
  }
}

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem('zeroshield_token');
  const url = `${API_BASE_URL}${endpoint}`;
  const method = (options.method || 'GET').toUpperCase();
  
  const headers = {
    'Content-Type': 'application/json',
    ...(token && { Authorization: `Bearer ${token}` }),
    ...options.headers,
  };

  try {
    const response = await fetch(url, {
      ...options,
      headers,
    });

    if (!response.ok) {
      if (response.status === 401) {
        // Token expired or invalid - dispatch local event so AuthContext handles it
        localStorage.removeItem('zeroshield_token');
        window.dispatchEvent(new Event('auth:unauthorized'));
      }
      
      const errorData = await response.json().catch(() => null);
      const details = errorData?.detail || errorData?.error || errorData?.message;
      const message = `API ${method} ${url} failed with HTTP ${response.status}${details ? `: ${details}` : ''}`;
      throw new APIError(response.status, message);
    }

    // Handle 204 No Content
    if (response.status === 204) {
      return {} as T;
    }

    return await response.json() as T;
  } catch (error) {
    if (error instanceof APIError) throw error;
    // Network errors (backend offline)
    throw new APIError(0, 'Failed to connect to backend server. Is it running?');
  }
}

export const api = {
  get: <T>(endpoint: string) => request<T>(endpoint, { method: 'GET' }),
  post: <T>(endpoint: string, data?: any) => request<T>(endpoint, { 
    method: 'POST', 
    body: data ? JSON.stringify(data) : undefined 
  }),
  put: <T>(endpoint: string, data?: any) => request<T>(endpoint, { 
    method: 'PUT', 
    body: data ? JSON.stringify(data) : undefined 
  }),
  delete: <T>(endpoint: string) => request<T>(endpoint, { method: 'DELETE' })
};

