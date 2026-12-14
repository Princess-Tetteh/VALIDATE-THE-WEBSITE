'use client';

import { useEffect } from 'react';
import Link from 'next/link';

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error('[verdikt] page error:', error.message);
  }, [error]);

  return (
    <div className="mx-auto flex min-h-screen max-w-xl flex-col items-center justify-center px-4 text-center">
      <p className="font-mono text-sm text-danger-400">500</p>
      <h1 className="mt-3 text-3xl font-semibold tracking-tight text-mist-100">
        Something broke on our side.
      </h1>
      <p className="mt-3 text-mist-400">
        The error was logged. Nothing about your scan leaves the server, so it is safe to try again.
      </p>
      <div className="mt-8 flex gap-3">
        <button
          type="button"
          onClick={reset}
          className="rounded-xl bg-signal-500 px-4 py-2.5 text-sm font-semibold text-ink-950 transition hover:bg-signal-400"
        >
          Try again
        </button>
        <Link
          href="/"
          className="rounded-xl border border-ink-600/70 px-4 py-2.5 text-sm text-mist-200 transition hover:border-ink-500"
        >
          Home
        </Link>
      </div>
    </div>
  );
}
