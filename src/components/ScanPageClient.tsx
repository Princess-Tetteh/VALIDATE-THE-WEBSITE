'use client';

import { ScanExperience } from './ScanExperience';

export function ScanPageClient({
  demoOptions,
  initialTarget,
}: {
  demoOptions: { target: string; label: string; description: string }[];
  initialTarget: string;
}) {
  return <ScanExperience demoOptions={demoOptions} initialTarget={initialTarget} />;
}
