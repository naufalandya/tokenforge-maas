import React from 'react';
import { X } from 'lucide-react';

export interface ToastMessage {
  id: string;
  tone: 'success' | 'error' | 'info';
  title: string;
  description?: string;
}

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}

export const ToastStack: React.FC<ToastStackProps> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;

  return (
    <div
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none"
      aria-live="polite"
    >
      {toasts.map((toast) => {
        const accentBorder =
          toast.tone === 'success'
            ? 'border-l-[#0F766E]'
            : toast.tone === 'error'
              ? 'border-l-[#B91C1C]'
              : 'border-l-[#0F4C81]';

        return (
          <div
            key={toast.id}
            className={`pointer-events-auto flex items-start justify-between gap-3 rounded-[4px] border border-[#E4E1DA] border-l-[3px] ${accentBorder} bg-white px-3.5 py-2.5 shadow-popover`}
          >
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-[#141413]">{toast.title}</div>
              {toast.description && (
                <div className="text-[11px] font-mono text-[#57534E] mt-0.5 break-words">
                  {toast.description}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="text-[#78716C] hover:text-[#141413] shrink-0 p-0.5"
              aria-label="Dismiss notification"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
};
