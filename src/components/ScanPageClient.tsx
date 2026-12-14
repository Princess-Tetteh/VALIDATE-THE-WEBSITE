'use client';

import { ScanExperience } from './ScanExperience';

export function ScanPageClient({
  demoOptions,
  initialTarget,
  checkCount,
}: {
  demoOptions: { target: string; label: string; description: string }[];
  initialTarget: string;
  checkCount: number;
}) {
  return (
    <ScanExperience
      demoOptions={demoOptions}
      initialTarget={initialTarget}
      checkCount={checkCount}
    />
  );
}
