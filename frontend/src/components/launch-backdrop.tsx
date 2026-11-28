import { useEffect, useRef, type RefObject } from 'react';
import { useMotionValueEvent, useReducedMotion, useSpring } from 'motion/react';

const spring = { stiffness: 115, damping: 28, restDelta: .02 };

export function LaunchBackdrop({ stage }: { stage: RefObject<HTMLElement | null> }) {
  const field = useRef<HTMLDivElement>(null);
  const x = useSpring(0, spring);
  const y = useSpring(0, spring);
  const reduced = useReducedMotion();

  useMotionValueEvent(x, 'change', (value) => field.current?.style.setProperty('--stage-x', value + 'px'));
  useMotionValueEvent(y, 'change', (value) => field.current?.style.setProperty('--stage-y', value + 'px'));

  useEffect(() => {
    const element = stage.current;
    if (!element || reduced || !matchMedia('(any-hover: hover) and (any-pointer: fine)').matches) return;

    function reset() {
      x.set(0);
      y.set(0);
    }

    function shift(event: PointerEvent) {
      if (event.pointerType !== 'mouse' || !element) return;
      const bounds = element.getBoundingClientRect();
      x.set(((event.clientX - bounds.left) / bounds.width - .5) * 26);
      y.set(((event.clientY - bounds.top) / bounds.height - .5) * 16);
    }

    element.addEventListener('pointermove', shift, { passive: true });
    element.addEventListener('pointerleave', reset);
    element.addEventListener('pointercancel', reset);
    return () => {
      element.removeEventListener('pointermove', shift);
      element.removeEventListener('pointerleave', reset);
      element.removeEventListener('pointercancel', reset);
      x.jump(0);
      y.jump(0);
    };
  }, [reduced, stage, x, y]);

  return <div className="launch-backdrop" aria-hidden="true">
    <div className="launch-backdrop-grid" />
    <div className="launch-backdrop-field" ref={field}>
      <div className="launch-backdrop-fins" />
      <div className="launch-backdrop-signal" />
      <div className="launch-backdrop-index" />
    </div>
  </div>;
}
