import React, { useEffect, useState } from 'react';
import {
  motion,
  AnimatePresence,
  useSpring,
  useReducedMotion,
  type Variants,
  type Transition,
} from 'motion/react';

/**
 * Shared MailSentra Motion Design System
 * Consistent spring physics, staggered entrances, and reduced-motion-safe primitives.
 */

export const SOC_EASE = [0.22, 1, 0.36, 1] as const;

export const socSpring: Transition = {
  type: 'spring',
  stiffness: 380,
  damping: 32,
  mass: 0.9,
};

export const socSnappySpring: Transition = {
  type: 'spring',
  stiffness: 460,
  damping: 30,
};

export const socSoftTransition: Transition = {
  duration: 0.24,
  ease: SOC_EASE,
};

export const pageTransitionVariants: Variants = {
  initial: { opacity: 0, y: 10 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.24, ease: SOC_EASE },
  },
  exit: {
    opacity: 0,
    y: -6,
    transition: { duration: 0.16, ease: SOC_EASE },
  },
};

export const staggerContainerVariants: Variants = {
  hidden: { opacity: 0 },
  visible: {
    opacity: 1,
    transition: {
      staggerChildren: 0.045,
      delayChildren: 0.02,
    },
  },
};

export const staggerItemVariants: Variants = {
  hidden: { opacity: 0, y: 10 },
  visible: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.24, ease: SOC_EASE },
  },
};

export const cardHoverTap = {
  whileHover: { y: -2, transition: { duration: 0.18, ease: SOC_EASE } },
  whileTap: { scale: 0.992, transition: { duration: 0.1 } },
};

export const buttonTapProps = {
  whileHover: { scale: 1.015 },
  whileTap: { scale: 0.97 },
  transition: socSnappySpring,
};

export const modalBackdropVariants: Variants = {
  hidden: { opacity: 0 },
  visible: { opacity: 1, transition: { duration: 0.18 } },
  exit: { opacity: 0, transition: { duration: 0.15 } },
};

export const modalPanelVariants: Variants = {
  hidden: { opacity: 0, scale: 0.96, y: 10 },
  visible: {
    opacity: 1,
    scale: 1,
    y: 0,
    transition: socSpring,
  },
  exit: {
    opacity: 0,
    scale: 0.97,
    y: 8,
    transition: { duration: 0.14, ease: SOC_EASE },
  },
};

export const collapseVariants: Variants = {
  collapsed: { opacity: 0, height: 0, overflow: 'hidden' },
  expanded: {
    opacity: 1,
    height: 'auto',
    overflow: 'hidden',
    transition: {
      height: { duration: 0.24, ease: SOC_EASE },
      opacity: { duration: 0.2, delay: 0.04 },
    },
  },
};

/**
 * Animated numeric counter that smoothly springs to the target value
 * while respecting prefers-reduced-motion.
 */
interface AnimatedCounterProps {
  value: number;
  decimals?: number;
  suffix?: string;
  className?: string;
}

export const AnimatedCounter: React.FC<AnimatedCounterProps> = ({
  value,
  decimals = 0,
  suffix = '',
  className = '',
}) => {
  const prefersReduced = useReducedMotion();
  const spring = useSpring(value, { stiffness: 120, damping: 22, mass: 0.8 });
  const [display, setDisplay] = useState<string>(
    decimals > 0 ? value.toFixed(decimals) : Math.round(value).toString()
  );

  useEffect(() => {
    if (prefersReduced) {
      setDisplay(decimals > 0 ? value.toFixed(decimals) : Math.round(value).toString());
      return;
    }
    spring.set(value);
  }, [value, decimals, prefersReduced, spring]);

  useEffect(() => {
    if (prefersReduced) return;
    const unsub = spring.on('change', (latest) => {
      setDisplay(decimals > 0 ? latest.toFixed(decimals) : Math.round(latest).toString());
    });
    return () => unsub();
  }, [spring, decimals, prefersReduced]);

  return (
    <span className={className}>
      {display}
      {suffix}
    </span>
  );
};

/**
 * Reusable Motion-wrapped section container for page entrances.
 */
interface MotionPageProps {
  children: React.ReactNode;
  className?: string;
}

export const MotionPage: React.FC<MotionPageProps> = ({ children, className = '' }) => (
  <motion.div
    variants={pageTransitionVariants}
    initial="initial"
    animate="animate"
    exit="exit"
    className={className}
  >
    {children}
  </motion.div>
);

export { motion, AnimatePresence };
