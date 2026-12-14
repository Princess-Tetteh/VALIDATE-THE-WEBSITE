'use client';

import { motion, useMotionTemplate, useMotionValue, useReducedMotion } from 'motion/react';
import { useEffect } from 'react';

/**
 * A soft radial glow that follows the pointer across the hero.
 * Pure CSS variables driven by motion values — no re-renders.
 */
export function LandingGlow() {
  const reduce = useReducedMotion();
  const mouseX = useMotionValue(50);
  const mouseY = useMotionValue(20);
  const background = useMotionTemplate`radial-gradient(600px circle at ${mouseX}% ${mouseY}%, rgba(52, 211, 153, 0.10), transparent 60%)`;

  useEffect(() => {
    if (reduce) return;
    const onMove = (e: PointerEvent) => {
      const x = (e.clientX / window.innerWidth) * 100;
      const y = (e.clientY / window.innerHeight) * 100;
      mouseX.set(x);
      mouseY.set(y);
    };
    window.addEventListener('pointermove', onMove, { passive: true });
    return () => window.removeEventListener('pointermove', onMove);
  }, [mouseX, mouseY, reduce]);

  return (
    <motion.div
      aria-hidden
      className="pointer-events-none absolute inset-0 -z-10"
      style={{ background }}
    />
  );
}
