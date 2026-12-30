import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { ApiError } from '../api/client';
import { verifyApiKey } from '../api/health';
import type { ApiKeyVerificationState } from '../api/types';

interface ApiKeyContextValue {
  /** Key held strictly in React memory; NEVER persisted to storage or logged. */
  apiKey: string;
  hasApiKey: boolean;
  verificationState: ApiKeyVerificationState;
  verificationMessage: string | null;
  setApiKey: (value: string) => void;
  clearApiKey: () => void;
  verifyCurrentKey: () => Promise<void>;
}

const ApiKeyContext = createContext<ApiKeyContextValue | null>(null);

export function ApiKeyProvider({ children }: { children: ReactNode }) {
  const [apiKey, setApiKeyRaw] = useState('');
  const [verificationState, setVerificationState] =
    useState<ApiKeyVerificationState>('not_configured');
  const [verificationMessage, setVerificationMessage] = useState<string | null>(null);

  const setApiKey = useCallback((value: string) => {
    setApiKeyRaw(value);
    const hasValue = value.trim().length > 0;
    setVerificationState(hasValue ? 'unverified' : 'not_configured');
    setVerificationMessage(null);
  }, []);

  const clearApiKey = useCallback(() => {
    setApiKeyRaw('');
    setVerificationState('not_configured');
    setVerificationMessage(null);
  }, []);

  const verifyCurrentKey = useCallback(async () => {
    const trimmed = apiKey.trim();
    if (!trimmed) {
      setVerificationState('not_configured');
      setVerificationMessage('Enter a local X-API-Key before verifying.');
      return;
    }

    setVerificationState('verifying');
    setVerificationMessage(null);
    try {
      await verifyApiKey(trimmed);
      setVerificationState('verified');
      setVerificationMessage('API key accepted by the backend (client auth verified).');
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.kind === 'unauthorized') {
          setVerificationState('invalid_key');
          setVerificationMessage('Rejected (HTTP 401): check SOAR_API_KEY in your backend .env.');
        } else if (err.kind === 'service_unavailable') {
          setVerificationState('backend_unconfigured');
          setVerificationMessage('Backend returned HTTP 503: confirm SOAR_API_KEY is configured.');
        } else if (err.kind === 'network_error') {
          setVerificationState('unreachable');
          setVerificationMessage('Backend API is unreachable. Start FastAPI and retry.');
        } else {
          setVerificationState('error');
          setVerificationMessage(err.message);
        }
      } else {
        setVerificationState('error');
        setVerificationMessage('Unexpected error while verifying API key.');
      }
    }
  }, [apiKey]);

  const value = useMemo<ApiKeyContextValue>(
    () => ({
      apiKey,
      hasApiKey: apiKey.trim().length > 0,
      verificationState,
      verificationMessage,
      setApiKey,
      clearApiKey,
      verifyCurrentKey,
    }),
    [apiKey, verificationState, verificationMessage, setApiKey, clearApiKey, verifyCurrentKey],
  );

  return <ApiKeyContext.Provider value={value}>{children}</ApiKeyContext.Provider>;
}

export function useApiKey(): ApiKeyContextValue {
  const ctx = useContext(ApiKeyContext);
  if (!ctx) {
    throw new Error('useApiKey must be used inside an ApiKeyProvider');
  }
  return ctx;
}
