'use client';

import dynamic from 'next/dynamic';
import { Loader2 } from 'lucide-react';

const HomeWorkspacePage = dynamic(
  () => import('@/components/home/HomeWorkspacePage'),
  {
    loading: () => (
      <div className="flex min-h-[40vh] items-center justify-center py-16">
        <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
      </div>
    ),
  }
);

export default function Home() {
  return <HomeWorkspacePage />;
}