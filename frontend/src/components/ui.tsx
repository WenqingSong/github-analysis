import { useEffect, useRef, useState } from 'react';
import type { ComponentPropsWithRef, HTMLAttributes, ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Select from '@radix-ui/react-select';
import { Check, ChevronDown, CircleAlert, Clipboard, Info, LoaderCircle, X } from 'lucide-react';
import { severities } from '../labels';
import type { Severity } from '../types';

type ButtonProps = ComponentPropsWithRef<'button'> & {
  variant?: 'primary' | 'plain' | 'quiet';
  busy?: boolean;
};

export function Button({ variant = 'plain', busy, className = '', type = 'button', disabled, children, ...attrs }: ButtonProps) {
  return <button type={type} {...attrs} className={`button button-${variant} ${className}`} disabled={disabled || busy} aria-busy={busy || undefined}>
    {busy && <LoaderCircle size={15} className="spin" aria-hidden="true" />}{children}
  </button>;
}

export function SeverityMark({ level }: { level: Severity }) {
  return <span className="severity-mark" data-severity={level}><i aria-hidden="true" />{severities[level]}</span>;
}

export function Notice({ children, tone = 'info', ...props }: HTMLAttributes<HTMLDivElement> & { tone?: 'info' | 'warning' | 'error' }) {
  const Icon = tone === 'info' ? Info : CircleAlert;
  return <div role={tone === 'error' ? 'alert' : undefined} {...props} className={`notice notice-${tone}`}>
    <Icon size={16} aria-hidden="true" /><div>{children}</div>
  </div>;
}

export function Skeleton({ label }: { label: string }) {
  return <div className="skeleton" role="status"><span className="sr-only">{label}</span><i /><i /><i /></div>;
}

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);

  async function copy() {
    if (timer.current) clearTimeout(timer.current);
    try {
      await navigator.clipboard.writeText(value);
      setState('done');
    } catch {
      setState('failed');
    }
    timer.current = setTimeout(() => setState('idle'), 3000);
  }

  return <div className="copy-control">
    <Button variant="quiet" className="button-small" onClick={copy} aria-label={label}>
      {state === 'done' ? <Check size={14} aria-hidden="true" /> : <Clipboard size={14} aria-hidden="true" />}
      {state === 'done' ? '已复制' : '复制'}
    </Button>
    <span className="sr-only" role="status">{state === 'done' ? '复制成功' : state === 'failed' ? '复制失败，请选择文字手动复制。' : ''}</span>
    {state === 'failed' && <span className="copy-error" aria-hidden="true">请手动复制</span>}
  </div>;
}

export interface Option<T extends string> { value: T; label: string }

export function Picker<T extends string>({ label, value, options, onChange }: {
  label: string; value: T; options: Option<T>[]; onChange: (value: T) => void;
}) {
  return <Select.Root value={value} onValueChange={(selected) => {
    const option = options.find((item) => item.value === selected);
    if (option) onChange(option.value);
  }}>
    <Select.Trigger className="picker" aria-label={label}>
      <Select.Value /><Select.Icon><ChevronDown size={14} aria-hidden="true" /></Select.Icon>
    </Select.Trigger>
    <Select.Portal>
      <Select.Content className="popup picker-menu" position="popper" align="start" sideOffset={5}>
        <Select.Viewport>
          {options.map((option) => <Select.Item className="popup-item" key={option.value} value={option.value}>
            <Select.ItemText>{option.label}</Select.ItemText><Select.ItemIndicator><Check size={14} aria-hidden="true" /></Select.ItemIndicator>
          </Select.Item>)}
        </Select.Viewport>
      </Select.Content>
    </Select.Portal>
  </Select.Root>;
}

export function DialogWindow({ open, onOpenChange, title, description, children, side = false, restoreFocus }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description: ReactNode;
  children: ReactNode;
  side?: boolean;
  restoreFocus?: () => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  return <Dialog.Root open={open} onOpenChange={onOpenChange}>
    <Dialog.Portal>
      <Dialog.Overlay className="dialog-overlay" />
      <Dialog.Content className={`dialog-window${side ? ' drawer' : ''}`} onOpenAutoFocus={(event) => {
        if (side) { event.preventDefault(); heading.current?.focus(); }
      }} onCloseAutoFocus={(event) => {
        if (restoreFocus) { event.preventDefault(); restoreFocus(); }
      }}>
        <header className="dialog-header">
          <div>
            <Dialog.Title asChild><h2 ref={heading} tabIndex={-1}>{title}</h2></Dialog.Title>
            <Dialog.Description>{description}</Dialog.Description>
          </div>
          <Dialog.Close asChild><Button variant="quiet" className="icon-button" aria-label="关闭窗口"><X size={18} aria-hidden="true" /></Button></Dialog.Close>
        </header>
        <div className="dialog-body">{children}</div>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>;
}
