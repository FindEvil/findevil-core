'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { Case } from '../types/Case';
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { AlertCircle, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { apiFetch } from '@/lib/api-client';
import {
  fetchOrganizationsShared,
  invalidateOrganizationDetailCache,
  invalidateOrganizationsCache,
} from '@/lib/shared-api-cache';

const CaseListView: React.FC = () => {
  const [cases, setCases] = useState<Case[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchCases();
  }, []);

  const fetchCases = async () => {
    try {
      console.log('Fetching cases from API...');
      const data = (await fetchOrganizationsShared()) as unknown as Case[];
      console.log('Successfully fetched cases:', data);
      setCases(data);
      setLoading(false);
      setError(null);
    } catch (error) {
      console.error('Error in fetchCases:', error);
      setError(error instanceof Error ? error.message : 'Failed to fetch cases. Please try again later.');
      setLoading(false);
    }
  };

  const handleDeleteCase = async (caseId: number, e: React.MouseEvent) => {
    e.preventDefault();
    if (window.confirm('Are you sure you want to delete this case? This action cannot be undone.')) {
      try {
        const response = await apiFetch(`/api/organizations/${caseId}/`, {
          method: 'DELETE',
        });
        if (response.ok) {
          invalidateOrganizationsCache();
          invalidateOrganizationDetailCache(caseId);
          setCases(cases.filter(c => c.id !== caseId));
        } else {
          throw new Error('Failed to delete case');
        }
      } catch (error) {
        console.error('Error deleting case:', error);
        alert('Failed to delete case. Please try again.');
      }
    }
  };

  if (loading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
        {[...Array(6)].map((_, index) => (
          <Skeleton key={index} className="h-[200px] w-full" />
        ))}
      </div>
    );
  }

  if (error) {
    return (
      <Alert variant="destructive">
        <AlertCircle className="h-4 w-4" />
        <AlertTitle>Error</AlertTitle>
        <AlertDescription>{error}</AlertDescription>
      </Alert>
    );
  }

  return (
    <div className={`bg-background text-foreground w-full px-6`}>
      {cases.length === 0 ? (
        <Alert>
          <AlertTitle>No cases found</AlertTitle>
          <AlertDescription>Create a new case to get started.</AlertDescription>
        </Alert>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 w-full">
          {cases.map((caseItem) => (
            <div key={caseItem.id} className="relative">
              <Button
                variant="ghost"
                size="icon"
                className="absolute top-2 right-2 z-10 h-6 w-6 p-0 hover:bg-red-100"
                onClick={(e) => handleDeleteCase(caseItem.id, e)}
              >
                <X className="h-4 w-4 text-red-500" />
              </Button>
              <Link href={`/organization/${caseItem.id}`} passHref>
                <Card 
                  className="transition-all duration-300 ease-in-out transform hover:-translate-y-1 hover:shadow-lg cursor-pointer"
                >
                  <CardHeader>
                    <CardTitle>{caseItem.name}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <p className="text-sm text-muted-foreground mb-2">{caseItem.description || 'No description'}</p>
                    <p className="text-sm font-semibold">Systems: {caseItem.systems?.length || 0}</p>
                    <p className="text-sm">Created: {new Date(caseItem.created_at).toLocaleDateString()}</p>
                    <p className="text-sm">Last Updated: {new Date(caseItem.last_updated).toLocaleDateString()}</p>
                  </CardContent>
                </Card>
              </Link>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

export default CaseListView;
