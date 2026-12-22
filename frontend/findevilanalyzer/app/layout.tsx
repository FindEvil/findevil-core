'use client'

import React from 'react';
import { ThemeProvider } from '../components/ThemeContext';
import '../styles/globals.css';
import { Inter, Martian_Mono } from 'next/font/google';
import { usePathname } from 'next/navigation';
import { SidebarProvider } from "@/components/ui/sidebar"
import { AppSidebar } from '@/components/app-sidebar';
import { Toaster } from "@/components/ui/toaster";
import { OrganizationProvider } from '@/contexts/OrganizationContext';
import { ModalBodyLockCleanup } from '@/components/modal-body-lock-cleanup';
import { DemoModeBanner } from '@/components/demo-mode-banner';

const inter = Inter({ subsets: ['latin'] });

/** Coding / monospace UI: Martian Mono (Evil Martians). Exposed as --font-martian-mono for Tailwind `font-mono`. */
const martianMono = Martian_Mono({
  subsets: ['latin'],
  display: 'swap',
  variable: '--font-martian-mono',
});

const themeScript = `
  try {
    var theme = localStorage.getItem('theme');
    var mode = localStorage.getItem('theme-mode');
    if (!mode) {
      if (theme === 'dark') {
        theme = 'classic';
        mode = 'dark';
        localStorage.setItem('theme', theme);
        localStorage.setItem('theme-mode', mode);
      } else if (theme === 'classic' || theme === 'synthwave' || theme === 'standard' || theme === 't3-chat') {
        mode = 'system';
        localStorage.setItem('theme-mode', mode);
      } else {
        theme = theme || 'classic';
        mode = 'system';
        localStorage.setItem('theme', theme);
        localStorage.setItem('theme-mode', mode);
      }
    }
    theme = (theme === 'synthwave' || theme === 'standard' || theme === 't3-chat') ? theme : 'classic';
    mode = mode || 'system';
    document.documentElement.setAttribute('data-theme', theme);
    var dark = mode === 'dark' || (mode === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    if (dark) document.documentElement.classList.add('dark');
    else document.documentElement.classList.remove('dark');
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'classic');
    document.documentElement.classList.add('dark');
  }
`;

function AppChrome({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const isLogin =
    pathname === '/login' ||
    pathname === '/setup' ||
    pathname === '/enterprise/sso/callback' ||
    pathname === '/enterprise/sso/no-access';

  if (isLogin) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background px-4">
        {children}
      </div>
    );
  }

  return (
    <SidebarProvider defaultOpen={true}>
      <div className="flex min-h-screen w-full">
        <AppSidebar />
        <div className="flex-1 flex flex-col overflow-x-hidden min-w-0">
          <div className="flex w-full min-w-0 justify-center">
            <div className="w-full max-w-[min(100%,2560px)] px-4">
              {children}
            </div>
          </div>
        </div>
      </div>
    </SidebarProvider>
  );
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  return (
    <html lang="en" className={martianMono.variable} suppressHydrationWarning>
      <head>
        <title>Find Evil</title>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body className={inter.className}>
        <DemoModeBanner />
        <ModalBodyLockCleanup />
        <ThemeProvider>
          <OrganizationProvider>
            <AppChrome>{children}</AppChrome>
          </OrganizationProvider>
          <Toaster />
        </ThemeProvider>
      </body>
    </html>
  );
}
