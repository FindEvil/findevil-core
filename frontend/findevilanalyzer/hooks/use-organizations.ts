import { useEffect, useState } from 'react'
import { apiFetch } from '@/lib/api-client'
import type { Organization } from '@/types/Organization'

export function useOrganizations() {
  const [organizations, setOrganizations] = useState<Organization[]>([])
  const [activeOrganization, setActiveOrganization] = useState<Organization | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    async function fetchOrganizations() {
      try {
        const response = await apiFetch('/api/organizations/')
        if (!response.ok) throw new Error('Failed to fetch organizations')
        const data = await response.json()
        setOrganizations(data)
        setActiveOrganization((current) => current ?? (data.length > 0 ? data[0] : null))
      } catch (error) {
        console.error('Error fetching organizations:', error)
      } finally {
        setLoading(false)
      }
    }

    void fetchOrganizations()
  }, [])

  return {
    organizations,
    activeOrganization,
    setActiveOrganization,
    loading,
  }
}

/** @deprecated Use useOrganizations */
export const useCases = useOrganizations;
