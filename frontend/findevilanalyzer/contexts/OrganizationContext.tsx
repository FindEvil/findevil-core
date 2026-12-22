import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import { getAccessToken } from '@/lib/auth';
import { fetchOrganizationDetailShared } from '@/lib/shared-api-cache';
import type { Organization } from '@/types/Organization';

const ACTIVE_ORG_KEY = 'findevil-active-organization';
const LEGACY_ACTIVE_CASE_KEY = 'findevil-active-case';

interface OrganizationContextType {
  activeOrganization: Organization | null;
  setActiveOrganization: (org: Organization | null) => void;
  refreshOrganization: () => Promise<void>;
}

const OrganizationContext = createContext<OrganizationContextType | undefined>(undefined);

function readStoredOrganization(): Organization | null {
  if (typeof window === 'undefined') return null;
  const saved = localStorage.getItem(ACTIVE_ORG_KEY) ?? localStorage.getItem(LEGACY_ACTIVE_CASE_KEY);
  if (!saved) return null;
  try {
    return JSON.parse(saved) as Organization;
  } catch {
    return null;
  }
}

export function OrganizationProvider({ children }: { children: React.ReactNode }) {
  const [activeOrganization, setActiveOrganizationState] = useState<Organization | null>(null);

  const setActiveOrganization = useCallback((org: Organization | null) => {
    setActiveOrganizationState(org);
    if (org) {
      localStorage.setItem(ACTIVE_ORG_KEY, JSON.stringify(org));
      localStorage.removeItem(LEGACY_ACTIVE_CASE_KEY);
    } else {
      localStorage.removeItem(ACTIVE_ORG_KEY);
      localStorage.removeItem(LEGACY_ACTIVE_CASE_KEY);
    }
  }, []);

  const refreshOrganization = useCallback(async () => {
    const stored = readStoredOrganization();
    if (stored && getAccessToken()) {
      try {
        const response = await fetchOrganizationDetailShared(stored.id, { force: true });
        if (response.ok && response.data) {
          setActiveOrganization(response.data as Organization);
        }
      } catch (error) {
        console.error('Error refreshing organization:', error);
      }
    }
  }, [setActiveOrganization]);

  useEffect(() => {
    const stored = readStoredOrganization();
    if (stored) setActiveOrganizationState(stored);
  }, []);

  const value = useMemo(
    () => ({ activeOrganization, setActiveOrganization, refreshOrganization }),
    [activeOrganization, setActiveOrganization, refreshOrganization]
  );

  return (
    <OrganizationContext.Provider value={value}>
      {children}
    </OrganizationContext.Provider>
  );
}

export function useOrganizationContext() {
  const context = useContext(OrganizationContext);
  if (context === undefined) {
    throw new Error('useOrganizationContext must be used within an OrganizationProvider');
  }
  return context;
}
