import type { Metadata, Viewport } from 'next';
import { GeistSans } from 'geist/font/sans';
import { GeistMono } from 'geist/font/mono';
import './globals.css';

export const metadata: Metadata = {
  title: {
    default: 'Verdikt — Know if a website is a scam before you trust it',
    template: '%s · Verdikt',
  },
  description:
    'Verdikt is the open-source website trust scanner. One URL, 45+ live checks across TLS, domain age, DNS blocklists, phishing feeds, page content and commerce — and one honest verdict.',
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? 'https://verdikt.vercel.app'),
  openGraph: {
    title: 'Verdikt — Know if a website is a scam before you trust it',
    description:
      'One URL. 45+ live checks. One honest verdict on whether a website could be a scam.',
    type: 'website',
    siteName: 'Verdikt',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Verdikt — Know if a website is a scam before you trust it',
    description: 'One URL. 45+ live checks. One honest verdict.',
  },
  robots: {
    index: true,
    follow: true,
  },
};

export const viewport: Viewport = {
  themeColor: '#05070b',
  width: 'device-width',
  initialScale: 1,
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${GeistSans.variable} ${GeistMono.variable}`}
      suppressHydrationWarning
    >
      <body className="antialiased">{children}</body>
    </html>
  );
}
